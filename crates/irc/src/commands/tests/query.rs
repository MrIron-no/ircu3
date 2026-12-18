//! Query commands on a `Server` around a real `Node` (fast timers), driven over client bytes.

use std::collections::BTreeMap;

use ircu3_core::event::{ChanFlag, Event, ModeChange, Payload, UserModeChange};

use ircu3_core::hlc::Stamp;

use ircu3_core::ids::{Incarnation, OriginId, ServerId, SessionId, Time};

use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};

use ircu3_node::frame::{Beacon, Digest, Frame, Hello};

use ircu3_node::io::{InjectOp, Input, LinkId, Output, RequestId};

use crate::config::{HisConfig, ServerConfig};

use crate::server::{ConnId, PeerInfo, Server, ServerInput, ServerOutput, ServerTimer};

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

/// The config of most tests here: IRCu's server hiding off, so replies name the real servers. The `his_*` tests use
/// the default (hiding on).
pub(crate) fn open_cfg() -> ServerConfig {
    let mut cfg = ServerConfig::new(S, "testnet");
    cfg.his = HisConfig::off("testnet");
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
    pub(crate) fn with(nodes: u32, cfg: ServerConfig) -> H {
        let (server, out) = Server::new(
            node_cfg(nodes),
            crate::config::unthrottled(cfg),
            Incarnation(7),
            t(0),
        );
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

    /// A single-member network, Ready with the default rules active.
    pub(crate) fn ready() -> H {
        H::ready_with(open_cfg())
    }

    pub(crate) fn ready_with(cfg: ServerConfig) -> H {
        let mut h = H::with(1, cfg);
        h.advance(300);
        assert_eq!(
            h.server.state().rules_version,
            ircu3_node::config::DEFAULT_MAX_RULES_VERSION
        );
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
        self.now_ms = self.now_ms.max(ms);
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
        text.split("\r\n")
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Send `text` and return the reply lines.
    pub(crate) fn ask(&mut self, conn: ConnId, text: &str) -> Vec<String> {
        self.take(conn);
        self.send(conn, text);
        self.take(conn)
    }

    /// Open and register `nick` (optionally requesting caps); the welcome burst is consumed.
    pub(crate) fn client_caps(
        &mut self,
        id: u64,
        nick: &str,
        caps: Option<&str>,
    ) -> (ConnId, SessionId) {
        self.open_client(id, nick, caps, false)
    }

    /// Open and register `nick` over TLS.
    pub(crate) fn client_tls(&mut self, id: u64, nick: &str) -> (ConnId, SessionId) {
        self.open_client(id, nick, None, true)
    }

    pub(crate) fn open_client(
        &mut self,
        id: u64,
        nick: &str,
        caps: Option<&str>,
        tls: bool,
    ) -> (ConnId, SessionId) {
        let conn = ConnId(id);
        self.input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: format!("192.0.2.{id}"),
                tls,
                cert_sha256: None,
                ..PeerInfo::default()
            },
        });
        if let Some(caps) = caps {
            self.send(conn, &format!("CAP REQ :{caps}"));
        }
        self.send(conn, &format!("NICK {nick}"));
        self.send(conn, &format!("USER {nick} 0 * :Real {nick}"));
        if caps.is_some() {
            self.send(conn, "CAP END");
        }
        let lines = self.take(conn);
        assert!(
            lines.iter().any(|l| l.contains(" 001 ")),
            "no welcome: {lines:?}"
        );
        let session = self.server.session_of(conn).expect("registered");
        (conn, session)
    }

    pub(crate) fn client(&mut self, id: u64, nick: &str) -> (ConnId, SessionId) {
        self.client_caps(id, nick, None)
    }

    /// A host (not server) injection through the node.
    pub(crate) fn inject(&mut self, op: InjectOp) {
        self.next_host_request += 1;
        let request = RequestId(self.next_host_request);
        self.input(ServerInput::Node(Input::Inject { request, op }));
    }

    /// A user of this server without a client connection.
    pub(crate) fn register(&mut self, session: SessionId, nick: &str, account: Option<&str>) {
        self.inject(InjectOp::Register {
            session,
            nick: nick.into(),
            ident: format!("~{nick}"),
            host: format!("{nick}.example"),
            realname: format!("Real {nick}"),
            account: account.map(str::to_string),
            invisible: false,
        });
        assert!(self.server.state().users.contains_key(&session));
    }

    pub(crate) fn join(&mut self, session: SessionId, channel: &str) {
        self.inject(InjectOp::Join {
            session,
            channel: channel.into(),
            key: None,
        });
    }

    pub(crate) fn mode(&mut self, session: SessionId, channel: &str, changes: Vec<ModeChange>) {
        self.inject(InjectOp::Mode {
            session,
            channel: channel.into(),
            changes,
        });
    }

    pub(crate) fn flag(&mut self, session: SessionId, channel: &str, flag: ChanFlag) {
        self.mode(session, channel, vec![ModeChange::Flag { flag, on: true }]);
    }

    pub(crate) fn away(&mut self, session: SessionId, message: &str) {
        self.inject(InjectOp::Away {
            session,
            message: Some(message.into()),
        });
    }

    /// Set `+i` on the session of `conn` (replicated state).
    pub(crate) fn invisible(&mut self, conn: ConnId) {
        let session = self.server.session_of(conn).expect("registered");
        self.inject(InjectOp::UserMode {
            session,
            changes: vec![UserModeChange::Invisible { on: true }],
        });
        assert!(self.server.state().users[&session].invisible);
    }
}

pub(crate) fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

pub(crate) fn codes(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| l.split(' ').nth(1).map(str::to_string))
        .collect()
}

// ---- a peer server (hub2) whose users can be split away ----

pub(crate) fn peer_origin(s: u32) -> OriginId {
    OriginId {
        server: ServerId(s),
        incarnation: Incarnation(100 + u64::from(s)),
    }
}

pub(crate) fn peer_stamp(s: u32, ms: u64) -> Stamp {
    Stamp {
        wall_ms: T0 + ms,
        counter: 0,
        server: ServerId(s),
        incarnation: Incarnation(100 + u64::from(s)),
    }
}

pub(crate) fn frame(h: &mut H, link: u64, f: &Frame) {
    h.input(ServerInput::Node(Input::Bytes {
        link: LinkId(link),
        data: f.encode(),
    }));
}

/// hub2 behind link 1.
pub(crate) struct Peer {
    pub(crate) seq: u64,
    pub(crate) beacon_no: u64,
}

impl Peer {
    pub(crate) fn establish(h: &mut H) -> Peer {
        h.input(ServerInput::Node(Input::LinkUp {
            link: LinkId(1),
            peer: ServerId(2),
        }));
        // The peer's version preamble comes before its Hello.
        h.input(ServerInput::Node(Input::Bytes {
            link: LinkId(1),
            data: ircu3_node::frame::Preamble::ours(ircu3_node::frame::ProtocolRange::BUILD)
                .encode(),
        }));
        let hello = Hello {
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
        };
        frame(h, 1, &Frame::Hello(hello));
        Peer {
            seq: 0,
            beacon_no: 0,
        }
    }

    pub(crate) fn beacon(&mut self, h: &mut H) {
        self.beacon_no += 1;
        let hlc = peer_stamp(2, h.now_ms);
        frame(
            h,
            1,
            &Frame::Digest(Digest::from(Beacon {
                origin: peer_origin(2),
                beacon_no: self.beacon_no,
                last_seq: self.seq,
                hlc,
                frontier: hlc,
                max_rules_version: ircu3_core::rules::SUPPORTED_MAX_RULES,
                view: BTreeMap::new(),
                branch: None,
                offer: None,
                held: Vec::new(),
            })),
        );
    }

    pub(crate) fn event(&mut self, h: &mut H, payload: Payload) {
        self.seq += 1;
        let e = Event {
            origin: peer_origin(2),
            seq: self.seq,
            stamp: Stamp {
                counter: u32::try_from(self.seq).expect("small"),
                ..peer_stamp(2, h.now_ms)
            },
            session: None,
            payload,
        };
        frame(h, 1, &Frame::Event(e));
    }

    /// Beacon every 20 ms up to `ms`.
    pub(crate) fn live_until(&mut self, h: &mut H, ms: u64) {
        while h.now_ms < ms {
            let next = (h.now_ms + 20).min(ms);
            h.advance(next);
            self.beacon(h);
        }
    }
}

pub(crate) const FAR: SessionId = SessionId(77);

/// hub1 hosts alice (conn 1) in `#c`; hub2 hosts `far` (session [`FAR`]), also in `#c`, visible.
pub(crate) fn with_peer() -> (H, Peer, ConnId, SessionId) {
    let mut h = H::with(2, open_cfg());
    h.advance(20);
    let mut p = Peer::establish(&mut h);
    p.live_until(&mut h, 400);
    let (a, sa) = h.client(1, "alice");
    h.join(sa, "#c");
    p.event(
        &mut h,
        Payload::UserRegister {
            session: FAR,
            nick: "far".into(),
            ident: "~far".into(),
            host: "far.example".into(),
            realname: "Far Away".into(),
            account: None,
            invisible: false,
        },
    );
    p.event(
        &mut h,
        Payload::ChannelJoin {
            session: FAR,
            channel: "#c".into(),
            key: None,
        },
    );
    p.live_until(&mut h, 600);
    assert!(h.server.visible().contains(&ServerId(2)));
    assert!(h.server.state().channels["#c"].members.contains_key(&FAR));
    h.take(a);
    (h, p, a, sa)
}

/// hub2 stops beaconing: hub1 partitions it off and, unless the node holds the `Netsplit` back
/// (`netsplit_delay_ms`), removes its users with the `Netsplit`.
pub(crate) fn split(h: &mut H) {
    let until = h.now_ms + 500;
    h.advance(until);
    assert!(!h.server.visible().contains(&ServerId(2)));
    assert!(
        h.server.state().users.contains_key(&FAR),
        "shown until the Netsplit"
    );
    let until = h.now_ms + 3_000;
    h.advance(until);
    assert_eq!(h.server.state().side, Some([ServerId(1)].into()));
}

// ---- dispatch ----

#[test]
fn other_commands_are_not_claimed() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let lines = h.ask(a, "FOO bar");
    assert_eq!(lines, vec![format!(":{S} 421 alice FOO :Unknown command")]);
}

/// alice plus `others` registered users (no connections), none in a channel.
pub(crate) fn crowd(others: u128) -> (H, ConnId, SessionId) {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    for i in 0..others {
        h.register(SessionId(1_000 + i), &format!("u{i}"), None);
    }
    (h, a, sa)
}

pub(crate) fn count(lines: &[String], code: &str) -> usize {
    codes(lines).iter().filter(|c| *c == code).count()
}

#[test]
fn remote_invisible_users_are_hidden_like_local_ones() {
    // +i is replicated: a user of another server with +i is left out of WHO and NAMES for those sharing no channel
    // with it, and counted as invisible by LUSERS, as in IRCu.
    let (mut h, mut p, a, sa) = with_peer();
    p.event(
        &mut h,
        Payload::UserMode {
            session: FAR,
            changes: vec![UserModeChange::Invisible { on: true }],
        },
    );
    assert!(h.server.state().users[&FAR].invisible);
    assert!(has(&h.ask(a, "WHO *"), " far "), "shares #c");
    assert!(
        has(
            &h.ask(a, "LUSERS"),
            ":There are 1 users and 1 invisible on 2 servers"
        ),
        "{:?}",
        h.ask(a, "LUSERS")
    );
    let (d, _) = h.client(4, "dave");
    let lines = h.ask(d, "WHO *");
    assert!(!has(&lines, " far "), "{lines:?}");
    assert_eq!(
        h.ask(d, "NAMES #c"),
        vec![
            format!(":{S} 353 dave = #c :@alice"),
            format!(":{S} 366 dave #c :End of /NAMES list."),
        ]
    );
    let _ = sa;
}

#[test]
fn split_only_channel_does_not_exist() {
    let (mut h, mut p, a, _) = with_peer();
    p.event(
        &mut h,
        Payload::ChannelJoin {
            session: FAR,
            channel: "#far".into(),
            key: None,
        },
    );
    let until = h.now_ms + 100;
    p.live_until(&mut h, until);
    split(&mut h);
    let nosuch = vec![format!(":{S} 403 alice #far :No such channel")];
    for cmd in [
        "PRIVMSG #far :hi",
        "TOPIC #far",
        "MODE #far",
        "MODE #far b",
        "KICK #far far",
        "PART #far",
    ] {
        assert_eq!(h.ask(a, cmd), nosuch, "{cmd}");
    }
}

#[test]
fn ison_and_userhost_need_a_parameter() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.ask(a, "ISON"),
        vec![format!(":{S} 461 alice ISON :Not enough parameters")]
    );
    assert_eq!(
        h.ask(a, "USERHOST"),
        vec![format!(":{S} 461 alice USERHOST :Not enough parameters")]
    );
}

#[test]
fn ison_and_userhost_hide_split_users() {
    let (mut h, _p, a, _) = with_peer();
    assert!(has(&h.ask(a, "ISON far"), ":far "));
    assert!(has(&h.ask(a, "USERHOST far"), "far=+~far@far.example"));
    split(&mut h);
    assert_eq!(h.ask(a, "ISON far"), vec![format!(":{S} 303 alice :")]);
    assert_eq!(h.ask(a, "USERHOST far"), vec![format!(":{S} 302 alice :")]);
}

// ---- peer nicks that fail local nick rules ----

pub(crate) const EVE: SessionId = SessionId(78);

pub(crate) const MAL: SessionId = SessionId(79);

pub(crate) fn peer_register(h: &mut H, p: &mut Peer, session: SessionId, nick: &str) {
    p.event(
        h,
        Payload::UserRegister {
            session,
            nick: nick.into(),
            ident: "~x".into(),
            host: "x.example".into(),
            realname: "X".into(),
            account: None,
            invisible: false,
        },
    );
}

pub(crate) fn peer_join(h: &mut H, p: &mut Peer, session: SessionId, channel: &str) {
    p.event(
        h,
        Payload::ChannelJoin {
            session,
            channel: channel.into(),
            key: None,
        },
    );
}

/// No line renders `nick` as a nick (as a source, in NAMES, WHO, WHOIS, NICK or JOIN).
pub(crate) fn never_rendered(lines: &[String], nick: &str) {
    for l in lines {
        assert!(
            !l.contains(&format!(":{nick}!"))
                && !l.contains(&format!(" {nick} "))
                && !l.ends_with(&format!(" {nick}"))
                && !l.contains(&format!(":{nick} "))
                && !l.ends_with(&format!(":{nick}")),
            "{nick:?} rendered: {l:?}"
        );
    }
}

/// hub2 also hosts `@eve` and `+mal` in `#c` and `#e` (created by `@eve`).
pub(crate) fn with_invalid_peers() -> (H, Peer, ConnId, SessionId) {
    let (mut h, mut p, a, sa) = with_peer();
    peer_register(&mut h, &mut p, EVE, "@eve");
    peer_register(&mut h, &mut p, MAL, "+mal");
    peer_join(&mut h, &mut p, EVE, "#e");
    peer_join(&mut h, &mut p, MAL, "#e");
    peer_join(&mut h, &mut p, EVE, "#c");
    peer_join(&mut h, &mut p, MAL, "#c");
    let until = h.now_ms + 200;
    p.live_until(&mut h, until);
    assert!(h.server.state().channels["#c"].members.contains_key(&EVE));
    assert!(h.server.state().channels["#e"].members[&EVE].op);
    (h, p, a, sa)
}

#[test]
fn lusers_does_not_count_invalid_peer_nicks() {
    let (mut h, _p, a, _) = with_invalid_peers();
    assert_eq!(h.server.state().users.len(), 4);
    // alice and far; not @eve and +mal.
    assert!(
        has(
            &h.ask(a, "LUSERS"),
            &format!(":{S} 251 alice :There are 2 users")
        ),
        "{:?}",
        h.ask(a, "LUSERS")
    );
}

#[test]
fn invalid_peer_nicks_are_not_shown_in_joins() {
    let (mut h, _p, a, _) = with_invalid_peers();
    let lines = h.take(a);
    never_rendered(&lines, "@eve");
    never_rendered(&lines, "+mal");
    assert!(!has(&lines, "JOIN"), "{lines:?}");
}

#[test]
fn invalid_peer_nicks_are_left_out_of_self_join_names() {
    let (mut h, mut p, a, _) = with_invalid_peers();
    h.take(a);
    h.send(a, "JOIN #e");
    let until = h.now_ms + 200;
    p.live_until(&mut h, until);
    let lines = h.take(a);
    assert!(has(&lines, " 353 alice = #e :alice"), "{lines:?}");
    never_rendered(&lines, "@eve");
    never_rendered(&lines, "+mal");
}

#[test]
fn invalid_peer_nicks_do_not_exist_for_queries() {
    let (mut h, _p, a, _) = with_invalid_peers();
    h.take(a);
    for query in [
        "NAMES #c",
        "NAMES",
        "WHO #c",
        "WHO",
        "WHO *.example",
        "LIST",
    ] {
        let lines = h.ask(a, query);
        never_rendered(&lines, "@eve");
        never_rendered(&lines, "+mal");
        assert!(!has(&lines, "~x"), "{query}: {lines:?}");
    }
    assert_eq!(codes(&h.ask(a, "WHOIS @eve")), ["401", "318"]);
    assert_eq!(codes(&h.ask(a, "WHOIS +mal")), ["401", "318"]);
    assert_eq!(codes(&h.ask(a, "WHO @eve")), ["315"]);
    assert_eq!(
        h.ask(a, "ISON @eve +mal far"),
        vec![format!(":{S} 303 alice :far ")]
    );
}

#[test]
fn peer_renaming_to_an_invalid_nick_quits_and_returns_when_valid_again() {
    let (mut h, mut p, a, _) = with_peer();
    p.event(
        &mut h,
        Payload::NickChange {
            session: FAR,
            nick: "@far".into(),
        },
    );
    let until = h.now_ms + 200;
    p.live_until(&mut h, until);
    let lines = h.take(a);
    never_rendered(&lines, "@far");
    assert!(has(&lines, ":far!~far@far.example QUIT"), "{lines:?}");
    assert!(!has(&lines, "NICK"), "{lines:?}");
    p.event(
        &mut h,
        Payload::NickChange {
            session: FAR,
            nick: "far2".into(),
        },
    );
    let until = h.now_ms + 200;
    p.live_until(&mut h, until);
    let lines = h.take(a);
    assert!(has(&lines, ":far2!~far@far.example JOIN #c"), "{lines:?}");
}

#[test]
fn actions_of_invalid_peer_nicks_show_the_server_as_actor() {
    let (mut h, mut p, a, sa) = with_invalid_peers();
    h.send(a, "JOIN #e");
    let until = h.now_ms + 200;
    p.live_until(&mut h, until);
    h.take(a);
    p.event(
        &mut h,
        Payload::ChannelTopic {
            session: EVE,
            channel: "#e".into(),
            text: "hello".into(),
        },
    );
    p.event(
        &mut h,
        Payload::ChannelKick {
            session: EVE,
            channel: "#e".into(),
            target: sa,
            reason: "bye".into(),
        },
    );
    let until = h.now_ms + 200;
    p.live_until(&mut h, until);
    let lines = h.take(a);
    never_rendered(&lines, "@eve");
    assert!(has(&lines, &format!(":{S} TOPIC #e :hello")), "{lines:?}");
    assert!(
        has(&lines, &format!(":{S} KICK #e alice :bye")),
        "{lines:?}"
    );
}

// ---- MAP / LINKS ----

/// hub1..hub3 fully meshed: hub2 is live behind link 1 with `far` (session [`FAR`]), hub3 never comes up; alice is on
/// hub1 (conn 1).
pub(crate) fn with_dead_hub3() -> (H, Peer, ConnId) {
    let mut h = H::with(3, open_cfg());
    h.advance(20);
    let mut p = Peer::establish(&mut h);
    p.live_until(&mut h, 400);
    let (a, _) = h.client(1, "alice");
    p.event(
        &mut h,
        Payload::UserConnect {
            session: FAR,
            nick: "far".into(),
            ident: "~far".into(),
            host: "far.example".into(),
        },
    );
    p.live_until(&mut h, 600);
    assert!(h.server.visible().contains(&ServerId(2)));
    assert!(!h.server.visible().contains(&ServerId(3)));
    assert!(h.server.state().users.contains_key(&FAR));
    h.take(a);
    (h, p, a)
}

// ---- head-in-sand (IRCu's HIS_* features, on by default) ----

/// [`with_peer`] with IRCu's default server hiding.
pub(crate) fn with_peer_hidden() -> (H, Peer, ConnId, SessionId) {
    let (mut h, p, a, sa) = with_peer();
    let his = HisConfig::ircu("testnet");
    assert_eq!(
        ServerConfig::new(S, "testnet").his,
        his,
        "the default hides"
    );
    h.server.set_his(his);
    (h, p, a, sa)
}

#[test]
fn his_off_shows_servers_and_hops() {
    let (mut h, _p, a, _) = with_peer();
    let lines = h.ask(a, "WHO hub2* s");
    assert!(has(&lines, " far H :1 Far Away"), "{lines:?}");
    let lines = h.ask(a, "WHOIS far");
    assert!(
        has(&lines, " 312 alice far hub2.testnet :ircu3 mesh server"),
        "{lines:?}"
    );
}

#[test]
fn his_disables_map_and_links() {
    let (mut h, _p, a) = with_dead_hub3();
    h.server.set_his(HisConfig::ircu("testnet"));
    assert_eq!(
        h.ask(a, "MAP"),
        vec![format!(
            ":{S} NOTICE alice :/MAP has been disabled, from CFV-165."
        )]
    );
    assert_eq!(
        h.ask(a, "LINKS"),
        vec![
            format!(":{S} 365 alice * :End of /LINKS list."),
            format!(":{S} NOTICE alice :/LINKS has been disabled, from CFV-165."),
        ]
    );
    // IRCu echoes the first parameter in 365, and points at HIS_URLSERVERS when set.
    let mut his = HisConfig::ircu("testnet");
    his.urlservers = Some("https://testnet.example/servers".into());
    h.server.set_his(his);
    assert_eq!(
        h.ask(a, "LINKS hub2.testnet hub1*"),
        vec![
            format!(":{S} 365 alice hub2.testnet :End of /LINKS list."),
            format!(
                ":{S} NOTICE alice :/LINKS has been disabled, from CFV-165.  Visit  https://testnet.example/servers"
            ),
        ]
    );
    assert_eq!(
        h.ask(a, "MAP"),
        vec![format!(
            ":{S} NOTICE alice :/MAP has been disabled, from CFV-165.  Visit  https://testnet.example/servers"
        )]
    );
}

/// `T0` in Unix seconds.
pub(crate) const T0_SECS: u64 = T0 / 1000;
