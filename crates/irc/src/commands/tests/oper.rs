//! OPER, the local user modes, WALLOPS, server notices and the operators' head-in-sand bypass on a `Server` around a
//! real `Node`, driven over client bytes. The host answers `OperRequest`s by comparing the password with the block's
//! `password_hash` verbatim (argon2 is the ircd shell's).

use std::collections::BTreeMap;

use ircu3_core::event::{Event, Payload};

use ircu3_core::hlc::Stamp;

use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId, Time};

use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};

use ircu3_node::frame::{Beacon, Digest, Frame, Hello};

use ircu3_node::io::{Input, LinkId, Output};

use crate::config::{HisConfig, ServerConfig};

use crate::oper::{OperBlock, OperResult};

use crate::server::{ConnId, PeerInfo, Server, ServerInput, ServerOutput, ServerTimer};

pub(crate) const S: &str = "hub1.testnet";

/// The network admin's secret key: [`H::set_nick_jupes`] signs with it.
pub(crate) const ADMIN: [u8; 32] = [5; 32];

pub(crate) const T0: u64 = 1_767_225_600_000;

pub(crate) const MS: u64 = 1_000_000;

pub(crate) const HUB2: OriginId = OriginId {
    server: ServerId(2),
    incarnation: Incarnation(102),
};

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
    cfg.admin_key = Some(ircu3_core::netconfig::public_key(&ADMIN));
    cfg.join_grace_ms = 10;
    cfg.heartbeat_interval_ms = 50;
    cfg.reachability_timeout_ms = 100;
    cfg
}

pub(crate) fn block(name: &str, password: &str, hosts: &[&str]) -> OperBlock {
    OperBlock {
        name: name.into(),
        password_hash: password.into(),
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
        class: "oper".into(),
        scope: None,
        cert_sha256: Vec::new(),
    }
}

/// The opers of every test server (class `oper`, IRCu's global defaults, unless said): `admin`/`secret` from
/// anywhere, `local`/`secret` scoped to hub1 (what a local operator was before operator classes), `tls` needing a
/// certificate as a second factor, `lan` only from 198.51.100.0/24, `away` scoped to hub2 (not this server; only
/// where the network has a hub2), `helper` of the default `helper` class.
pub(crate) fn server_cfg() -> ServerConfig {
    let mut cfg = ServerConfig::new(S, "testnet");
    let mut local = block("local", "secret", &["*@*"]);
    local.scope = Some(vec!["hub1".into()]);
    let mut away = block("away", "secret", &["*@*"]);
    away.scope = Some(vec!["hub2".into()]);
    let mut helper = block("helper", "secret", &["*@*"]);
    helper.class = "helper".into();
    let mut tls = block("tls", "secret", &["*"]);
    tls.cert_sha256 = vec!["ab".repeat(32)];
    cfg.opers = vec![
        block("admin", "secret", &["*@*"]),
        local,
        tls,
        block("lan", "secret", &["*@198.51.100.0/24"]),
        away,
        helper,
    ];
    cfg
}

/// The server plus a tiny host: timers, per-connection output, and answers to `OperRequest`s.
pub(crate) struct H {
    pub(crate) server: Server,
    pub(crate) now_ms: u64,
    pub(crate) timers: BTreeMap<ServerTimer, u64>,
    pub(crate) rx: BTreeMap<ConnId, Vec<u8>>,
    /// `ServerOutput::Log` texts, in order.
    pub(crate) logs: Vec<String>,
}

impl H {
    pub(crate) fn with(node: NodeConfig, cfg: ServerConfig) -> H {
        let (server, out) =
            Server::new(node, crate::config::unthrottled(cfg), Incarnation(7), t(0));
        let mut h = H {
            server,
            now_ms: 0,
            timers: BTreeMap::new(),
            rx: BTreeMap::new(),
            logs: Vec::new(),
        };
        h.absorb(out);
        h
    }

    /// Ready, one hub.
    pub(crate) fn ready(cfg: ServerConfig) -> H {
        let mut h = H::with(node_cfg(1), cfg);
        h.advance(300);
        // The log's line that the server became ready.
        h.logs.clear();
        h
    }

    pub(crate) fn absorb(&mut self, out: Vec<ServerOutput>) {
        let mut answers = Vec::new();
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
                ServerOutput::Log { text } => self.logs.push(text),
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
                    answers.push(ServerInput::OperResult {
                        conn,
                        attempt,
                        result,
                    });
                }
                _ => {}
            }
        }
        for a in answers {
            self.input(a);
        }
    }

    pub(crate) fn input(&mut self, input: ServerInput) {
        let out = self.server.handle(t(self.now_ms), input);
        self.absorb(out);
    }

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

    pub(crate) fn take(&mut self, conn: ConnId) -> Vec<String> {
        let data = self.rx.remove(&conn).unwrap_or_default();
        let text = String::from_utf8(data).expect("utf8");
        text.split("\r\n")
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// `text` from `conn`, then what `conn` received.
    pub(crate) fn ask(&mut self, conn: ConnId, text: &str) -> Vec<String> {
        self.take(conn);
        self.send(conn, text);
        self.take(conn)
    }

    pub(crate) fn open(&mut self, id: u64, ip: &str, cert: Option<&str>) -> ConnId {
        let conn = ConnId(id);
        self.input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: ip.into(),
                tls: cert.is_some(),
                cert_sha256: cert.map(str::to_string),
                ..PeerInfo::default()
            },
        });
        conn
    }

    pub(crate) fn register(&mut self, conn: ConnId, nick: &str) {
        self.send(
            conn,
            &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
        );
        let lines = self.take(conn);
        assert!(has(&lines, " 001 "), "no welcome: {lines:?}");
    }

    /// A registered client from 192.0.2.`id`.
    pub(crate) fn client(&mut self, id: u64, nick: &str) -> ConnId {
        let conn = self.open(id, &format!("192.0.2.{id}"), None);
        self.register(conn, nick);
        conn
    }

    /// Propose and apply signed network config `version` (this server's network) whose nick jupes are `nicks`.
    pub(crate) fn set_nick_jupes(&mut self, version: u64, nicks: &[&str]) {
        let mut config = self
            .server
            .node()
            .network()
            .to_net_config(version, ircu3_core::netconfig::public_key(&ADMIN));
        config.nick_jupes = nicks.iter().map(|n| n.to_string()).collect();
        self.input(ServerInput::Node(Input::ProposeNetworkConfig {
            request: ircu3_node::io::RequestId(1 << 40 | version),
            signature: config.sign(&ADMIN),
            config,
            expect_head: None,
        }));
        assert_eq!(
            ircu3_core::rules::nick_jupes(self.server.state()),
            nicks,
            "config {version} not applied"
        );
    }

    /// [`H::ready`] with the client OPMODE switched on in signed network config 1 (`features.opmode`).
    pub(crate) fn ready_opmode(cfg: ServerConfig) -> H {
        let mut h = H::ready(cfg);
        let mut config = h
            .server
            .node()
            .network()
            .to_net_config(1, ircu3_core::netconfig::public_key(&ADMIN));
        config.features.opmode = true;
        h.propose(config);
        h
    }

    /// Propose and apply the signed network config `config` (signed here with [`ADMIN`]).
    pub(crate) fn propose(&mut self, config: ircu3_core::netconfig::NetConfig) {
        let version = config.version;
        self.input(ServerInput::Node(Input::ProposeNetworkConfig {
            request: ircu3_node::io::RequestId(1 << 41 | version),
            signature: config.sign(&ADMIN),
            config,
            expect_head: None,
        }));
        assert_eq!(
            self.server.state().network.as_ref().map(|n| n.version),
            Some(version),
            "config {version} not applied"
        );
    }

    /// A registered client that opered as `admin`; its output is consumed.
    pub(crate) fn oper(&mut self, id: u64, nick: &str) -> ConnId {
        let conn = self.client(id, nick);
        let lines = self.ask(conn, "OPER admin secret");
        assert!(has(&lines, " 381 "), "{lines:?}");
        conn
    }

    /// Log `conn`'s user in to `account` (`UserAccount`, as SASL after registration does) and set `+x`: its host is
    /// hidden as `<account>.users.undernet.org` (`HasHiddenHost`). Output is consumed.
    pub(crate) fn hide_host(&mut self, conn: ConnId, account: &str) {
        let session = self.server.session_of(conn).expect("registered");
        self.input(ServerInput::Node(Input::Inject {
            request: ircu3_node::io::RequestId(1 << 41 | session.0 as u64),
            op: ircu3_node::io::InjectOp::Account {
                session,
                account: account.into(),
                id: 0,
                flags: None,
            },
        }));
        self.take(conn);
        let nick = self.server.nick_of(conn).to_string();
        self.ask(conn, &format!("MODE {nick} +x"));
        assert!(self.server.state().users[&session].umodes.hidden_host);
    }
}

pub(crate) fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

pub(crate) fn notices(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| l.strip_prefix(&format!(":{S} NOTICE * :*** Notice -- ")))
        .map(str::to_string)
        .collect()
}

// ---- head-in-sand ----

#[test]
fn operators_see_through_head_in_sand() {
    let mut cfg = server_cfg();
    cfg.his = HisConfig::ircu("testnet");
    let mut h = H::ready(cfg);
    let u = h.client(1, "user");
    let o = h.oper(2, "op");
    assert!(has(&h.ask(u, "MAP"), "/MAP has been disabled"));
    assert!(has(&h.ask(o, "MAP"), " 017 op "), "operators get the map");
    assert!(has(&h.ask(u, "LINKS"), "/LINKS has been disabled"));
    assert!(has(&h.ask(o, "LINKS"), &format!(" 364 op {S} ")));
    assert!(has(
        &h.ask(u, "WHOIS user"),
        &format!(" 312 user user {S} ")
    ));
    assert!(has(&h.ask(u, "WHOIS op"), " 312 user op *.testnet "));
    assert!(has(&h.ask(o, "WHOIS user"), &format!(" 312 op user {S} ")));
    assert!(has(&h.ask(o, "WHOIS user"), " 317 op user "), "idle time");
    assert!(has(&h.ask(u, &format!("TIME {S}")), " 481 user "));
    assert!(has(&h.ask(o, &format!("TIME {S}")), " 391 op "));
    assert!(has(&h.ask(u, &format!("INFO {S}")), " 481 user "));
    assert!(has(&h.ask(o, &format!("INFO {S}")), " 374 op "));
    assert!(has(&h.ask(u, "WHOWAS x 1 nowhere"), " 481 user "));
    assert!(has(&h.ask(o, "WHOWAS x 1 nowhere"), " 402 op nowhere "));
    assert!(has(&h.ask(u, "ADMIN nowhere"), " 481 user "));
    assert!(has(&h.ask(o, "ADMIN nowhere"), " 402 op nowhere "));
    assert!(has(
        &h.ask(u, "WHO op"),
        " 352 user * op 192.0.2.2 *.testnet op H* :3 "
    ));
    assert!(has(
        &h.ask(o, "WHO user"),
        &format!(" 352 op * user 192.0.2.1 {S} user H :0 ")
    ));
}

#[test]
fn whois_and_who_show_local_operators() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    h.oper(2, "op");
    let lines = h.ask(u, "WHOIS op");
    assert!(
        has(&lines, &format!(":{S} 313 user op :is an IRC Operator")),
        "{lines:?}"
    );
    assert!(!has(&h.ask(u, "WHOIS user"), " 313 "));
    assert!(has(&h.ask(u, "WHO op"), " op H* :3 "), "SeeOper flag");
    // An operator asking also sees i, w and g.
    let o = h.oper(3, "op2");
    h.ask(u, "MODE user +iw");
    assert!(has(&h.ask(o, "WHO user"), " user Hiw :0 "));
    assert!(has(&h.ask(o, "WHO op"), " op H*wg :0 "));
}

// ---- server notices ----

#[test]
fn connexit_notices_follow_the_feature() {
    let mut cfg = server_cfg();
    cfg.connexit_notices = true;
    let mut h = H::ready(cfg);
    let o = h.oper(1, "op");
    h.ask(o, "MODE op +s +16384");
    let b = h.client(2, "bob");
    let lines = notices(&h.take(o));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with(
            "Client connecting: bob (bob@192.0.2.2) [192.0.2.2] {default} [Real bob] <"
        ),
        "{lines:?}"
    );
    h.send(b, "QUIT :bye");
    let lines = notices(&h.take(o));
    assert!(
        lines.len() == 1
            && lines[0]
                .starts_with("Client exiting: bob (bob@192.0.2.2) [Quit: bye] [192.0.2.2] <"),
        "{lines:?}"
    );
    // Off (IRCu's default): nothing.
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    h.ask(o, "MODE op +s +16384");
    h.client(2, "bob");
    assert!(notices(&h.take(o)).is_empty());
}

#[test]
fn nick_changes_need_their_bit() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    let b = h.client(2, "bob");
    h.take(o);
    h.send(b, "NICK robert");
    assert!(
        notices(&h.take(o)).is_empty(),
        "not in the operator default"
    );
    h.ask(o, "MODE op +s +262144");
    h.send(b, "NICK bobby");
    assert_eq!(
        notices(&h.take(o)),
        vec!["Nick change: From robert to bobby [bob@192.0.2.2] <hub1.testnet>".to_string()]
    );
}

#[test]
fn throttled_connections_are_noticed() {
    let mut cfg = server_cfg();
    cfg.ipcheck.clone_delay = 0;
    let mut h = H::ready(cfg);
    let o = h.oper(1, "op");
    h.advance(2_000);
    h.take(o);
    for id in 10..20 {
        h.open(id, "203.0.113.5", None);
    }
    let lines = notices(&h.take(o));
    assert!(
        lines.contains(&"Throttled connection from 203.0.113.5".to_string()),
        "{lines:?}"
    );
}

/// Three hubs; hub2 links, beacons and introduces `far`, then goes silent (and later comes back).
#[test]
fn mesh_notices_for_junctions_breaks_remote_clients_and_links() {
    let mut h = H::with(node_cfg(3), server_cfg());
    h.advance(20);
    let o = h.oper(1, "op");
    h.ask(o, "MODE op +s +1835008");
    h.take(o);
    h.input(ServerInput::Node(Input::LinkUp {
        link: LinkId(1),
        peer: ServerId(2),
    }));
    // The peer's version preamble comes before its Hello.
    h.input(ServerInput::Node(Input::Bytes {
        link: LinkId(1),
        data: ircu3_node::frame::Preamble::ours(ircu3_node::frame::ProtocolRange::BUILD).encode(),
    }));
    let hello = Frame::Hello(Hello {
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
    });
    h.input(peer(&hello));
    h.now_ms = 30;
    let hlc = Stamp {
        wall_ms: T0 + 5,
        counter: 1,
        server: ServerId(2),
        incarnation: Incarnation(102),
    };
    h.input(peer(&Frame::Digest(Digest::from(Beacon {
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
    }))));
    h.advance(60);
    let lines = notices(&h.take(o));
    assert!(
        lines.contains(&"Link with hub2.testnet established.".to_string()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"Net junction: hub1.testnet hub2.testnet".to_string()),
        "{lines:?}"
    );
    let far = SessionId(99);
    let event = |seq: u64, payload: Payload| {
        Frame::Event(Event {
            origin: HUB2,
            seq,
            stamp: Stamp {
                wall_ms: T0 + 55 + seq,
                counter: 0,
                ..hlc
            },
            session: Some((far, Generation(0))),
            payload,
        })
    };
    h.input(peer(&event(
        1,
        Payload::UserConnect {
            session: far,
            nick: "far".into(),
            ident: "~f".into(),
            host: "far.example".into(),
        },
    )));
    h.input(peer(&event(
        2,
        Payload::NickChange {
            session: far,
            nick: "faraway".into(),
        },
    )));
    let lines = notices(&h.take(o));
    assert_eq!(
        lines,
        vec![
            "Remote client connecting: far (~f@far.example) [] <hub2.testnet>".to_string(),
            "Nick change: From far to faraway [~f@far.example] <hub2.testnet>".to_string(),
        ]
    );
    h.input(peer(&event(
        3,
        Payload::UserQuit {
            session: far,
            reason: "Quit: later".into(),
        },
    )));
    assert_eq!(
        notices(&h.take(o)),
        vec![
            "Remote client exiting: faraway (~f@far.example) [Quit: later] <hub2.testnet>"
                .to_string()
        ]
    );
    // hub2 goes silent: it is no longer visible, but the link stays up until its Ping timeout (twice `ping_freq`).
    // Its users stay shown, so there is no break until the Netsplit that follows the Partition.
    h.advance(400);
    assert_eq!(notices(&h.take(o)), Vec::<String>::new());
    h.advance(3_400);
    assert_eq!(
        notices(&h.take(o)),
        vec![
            "Net break: hub1.testnet hub2.testnet (no longer visible)".to_string(),
            "Partition: this branch continues with hub1.testnet".to_string(),
        ]
    );
}

pub(crate) fn peer(f: &Frame) -> ServerInput {
    ServerInput::Node(Input::Bytes {
        link: LinkId(1),
        data: f.encode(),
    })
}

/// `s_user.c` 1218-1226 over client bytes: the head-in-sand settings `snotices_oper_only` and `debug_oper_only`
/// (`SET HIS_SNOTICES_OPER_ONLY`, `SET HIS_DEBUG_OPER_ONLY`) decide whether a client may set `+s` and `+g`.
#[test]
fn snotices_and_debug_oper_only_follow_the_settings() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    h.ask(u, "MODE user +sg");
    let lines = h.ask(u, "MODE user");
    assert!(
        lines.iter().any(|l| l.ends_with(" 221 user +")),
        "{lines:?}"
    );
    let mut his = HisConfig::ircu("testnet");
    his.snotices_oper_only = false;
    his.debug_oper_only = false;
    h.server.set_his(his);
    h.ask(u, "MODE user +sg");
    let lines = h.ask(u, "MODE user");
    assert!(has(&lines, " 221 user +sg"), "{lines:?}");
}
