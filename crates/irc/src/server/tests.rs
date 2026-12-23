//! `Server` around a real single-member `Node` (fast timers), driven over client bytes.

use std::collections::BTreeMap;

use ircu3_core::event::Event;
use ircu3_core::event::{ChanFlag, ModeChange, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{OriginId, ServerId};
use ircu3_core::netconfig;
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, Role};
use ircu3_node::frame::{Beacon, Digest, Frame, Hello};
use ircu3_node::io::LinkId;

use super::*;
use crate::conn::{ConnEvent, derive_session_id};

mod batched_messages;
mod in_order_views;
mod link_notices;
mod nick_collision;
mod soft_split;

const S: &str = "hub1.testnet";
const T0: u64 = 1_767_225_600_000;
const SEC_MS: u64 = 1_000;

fn t(ms: u64) -> Time {
    Time {
        wall_ms: T0 + ms,
        mono_ns: ms * MS,
    }
}

fn node_cfg() -> NodeConfig {
    node_cfg_n(1)
}

/// Hubs hub1..hubN, fully meshed; this server is hub1.
fn node_cfg_n(n: u32) -> NodeConfig {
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
    cfg.admin_key = Some(netconfig::public_key(&ADMIN));
    cfg.join_grace_ms = 10;
    cfg.heartbeat_interval_ms = 50;
    cfg.reachability_timeout_ms = 100;
    cfg
}

/// Secret key of the network admin the node pins.
const ADMIN: [u8; 32] = [7; 32];

/// The server plus a tiny host: timers, per-connection output, closes and passed-through node outputs.
struct H {
    server: Server,
    now_ms: u64,
    timers: BTreeMap<ServerTimer, u64>,
    rx: BTreeMap<ConnId, Vec<u8>>,
    closed: BTreeMap<ConnId, String>,
    node_out: Vec<Output>,
    auth: Vec<(ConnId, u64, AuthRequest)>,
    cancels: Vec<(ConnId, u64)>,
    /// The read gate of each connection the server ever paused or resumed (`true`: paused).
    gates: BTreeMap<ConnId, bool>,
    next_host_request: u64,
    /// `ServerOutput::Warning` texts, in order.
    warnings: Vec<String>,
}

impl H {
    /// Fresh server, not yet Ready.
    fn new() -> H {
        H::with_cfg(ServerConfig::new(S, "testnet"))
    }

    fn with_cfg(cfg: ServerConfig) -> H {
        H::with_node(node_cfg(), cfg)
    }

    fn with_node(node: NodeConfig, cfg: ServerConfig) -> H {
        let (server, out) =
            Server::new(node, crate::config::unthrottled(cfg), Incarnation(7), t(0));
        let mut h = H {
            server,
            now_ms: 0,
            timers: BTreeMap::new(),
            rx: BTreeMap::new(),
            closed: BTreeMap::new(),
            node_out: Vec::new(),
            auth: Vec::new(),
            cancels: Vec::new(),
            gates: BTreeMap::new(),
            next_host_request: 0,
            warnings: Vec::new(),
        };
        h.absorb(out);
        h
    }

    /// Ready with the default rules active.
    fn ready() -> H {
        let mut h = H::new();
        h.advance(300);
        assert!(h.server.ready());
        assert_eq!(
            h.server.state().rules_version,
            ircu3_node::config::DEFAULT_MAX_RULES_VERSION
        );
        h
    }

    fn absorb(&mut self, out: Vec<ServerOutput>) {
        for o in out {
            match o {
                ServerOutput::Node(Output::SetTimer { timer, at_mono_ns }) => {
                    self.timers.insert(ServerTimer::Node(timer), at_mono_ns);
                }
                ServerOutput::Node(o) => self.node_out.push(o),
                ServerOutput::SetSweep { at_mono_ns } => {
                    self.timers.insert(ServerTimer::Sweep, at_mono_ns);
                }
                ServerOutput::ClientSend { conn, data, .. } => {
                    assert!(!self.closed.contains_key(&conn), "send after close");
                    self.rx.entry(conn).or_default().extend(data);
                }
                ServerOutput::ClientClose { conn, error } => {
                    self.closed.insert(conn, error);
                }
                ServerOutput::AuthRequest {
                    conn,
                    attempt,
                    request,
                } => self.auth.push((conn, attempt, request)),
                ServerOutput::AuthCancel { conn, attempt } => self.cancels.push((conn, attempt)),
                ServerOutput::ClientReadGate { conn, paused } => {
                    self.gates.insert(conn, paused);
                }
                // Lookups are off (`ServerConfig::new`); `WEBIRC` is tested in `server/lookup/tests.rs`, `OPER` in
                // `commands/oper/tests.rs`.
                ServerOutput::LookupRequest { .. }
                | ServerOutput::LookupCancel { .. }
                | ServerOutput::WebircRequest { .. }
                | ServerOutput::OperRequest { .. }
                | ServerOutput::Rehash { .. }
                | ServerOutput::Restart { .. }
                | ServerOutput::Die { .. }
                | ServerOutput::P10(_)
                | ServerOutput::Service(_)
                | ServerOutput::AccountLookup { .. } => {}
                ServerOutput::Warning { text } => self.warnings.push(text),
                ServerOutput::Log { .. } => {}
            }
        }
    }

    fn input(&mut self, input: ServerInput) {
        let out = self.server.handle(t(self.now_ms), input);
        self.absorb(out);
    }

    /// Fire every timer due up to `ms`, in time order.
    fn advance(&mut self, ms: u64) {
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

    fn open(&mut self, id: u64) -> ConnId {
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
        conn
    }

    fn send(&mut self, conn: ConnId, text: &str) {
        self.input(ServerInput::ClientBytes {
            conn,
            data: text.as_bytes().to_vec(),
        });
    }

    /// Every complete line received on `conn` since the last call.
    fn take(&mut self, conn: ConnId) -> Vec<String> {
        let data = self.rx.remove(&conn).unwrap_or_default();
        let text = String::from_utf8(data).expect("utf8");
        assert!(text.is_empty() || text.ends_with("\r\n"), "partial line");
        text.split("\r\n")
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Open and register `nick`; the welcome burst is consumed.
    fn client(&mut self, id: u64, nick: &str) -> (ConnId, SessionId) {
        let conn = self.open(id);
        self.send(
            conn,
            &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\n"),
        );
        let lines = self.take(conn);
        assert!(
            lines.iter().any(|l| l.contains(" 001 ")),
            "no welcome: {lines:?}"
        );
        let session = self.server.session_of(conn).expect("registered");
        (conn, session)
    }

    /// Propose and apply signed network config `version` (the single-member network) with ban exceptions on or off.
    fn set_exceptions(&mut self, version: u64, on: bool) {
        let mut config = node_cfg()
            .network
            .to_net_config(version, netconfig::public_key(&ADMIN));
        config.features.ban_exceptions = on;
        self.next_host_request += 1;
        let request = RequestId(self.next_host_request);
        self.input(ServerInput::Node(Input::ProposeNetworkConfig {
            request,
            signature: config.sign(&ADMIN),
            config,
            expect_head: None,
        }));
        assert_eq!(self.server.ban_exceptions(), on);
    }

    /// A host (not server) injection through the node.
    fn host_inject(&mut self, op: InjectOp) {
        self.next_host_request += 1;
        let request = RequestId(self.next_host_request);
        self.input(ServerInput::Node(Input::Inject { request, op }));
    }

    fn join(&mut self, session: SessionId, channel: &str) {
        self.host_inject(InjectOp::Join {
            session,
            channel: channel.into(),
            key: None,
        });
    }

    fn user(&self, session: SessionId) -> Option<&ircu3_core::state::User> {
        self.server.state().users.get(&session)
    }
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

fn codes(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| {
            let mut words = l.split(' ');
            words.next();
            words
                .next()
                .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string)
        })
        .collect()
}

fn payloads(h: &H) -> Vec<Payload> {
    h.server
        .node()
        .audit(0)
        .events
        .into_iter()
        .map(|e| e.payload)
        .collect()
}

// ---- setup and helpers ----

#[test]
fn new_schedules_the_sweep_and_node_timers() {
    let h = H::new();
    assert_eq!(h.timers.get(&ServerTimer::Sweep), Some(&(SEC_MS * MS)));
    assert!(h.timers.contains_key(&ServerTimer::Node(TimerId::Beacon)));
    assert!(
        h.timers
            .contains_key(&ServerTimer::Node(TimerId::JoinGrace))
    );
    assert!(!h.server.ready());
}

#[test]
fn server_request_ids_have_the_high_bit() {
    assert!(is_server_request(RequestId(SERVER_REQUEST_BIT | 1)));
    assert!(!is_server_request(RequestId(1)));
    assert!(!is_server_request(RequestId(SERVER_REQUEST_BIT - 1)));
    let mut h = H::ready();
    let r1 = h.server.alloc_request();
    let r2 = h.server.alloc_request();
    assert!(is_server_request(r1) && is_server_request(r2));
    assert!(r2.0 > r1.0);
}

#[test]
fn flush_gate_defers_while_settling_at_most_the_limit() {
    let mut since = None;
    assert_eq!(flush_gate(false, &mut since, 10, 5), Gate::Flush);
    assert_eq!(since, None);
    assert_eq!(flush_gate(true, &mut since, 10, 5), Gate::Defer);
    assert_eq!(since, Some(10));
    assert_eq!(flush_gate(true, &mut since, 14, 5), Gate::Defer);
    assert_eq!(flush_gate(true, &mut since, 15, 5), Gate::Flush);
    assert_eq!(
        flush_gate(true, &mut since, 16, 5),
        Gate::Flush,
        "still past"
    );
    assert_eq!(flush_gate(false, &mut since, 17, 5), Gate::Flush);
    assert_eq!(since, None, "settling over: next deferral starts afresh");
    assert_eq!(flush_gate(true, &mut since, 20, 5), Gate::Defer);
}

#[test]
fn rate_bucket_refills_up_to_burst() {
    let mut b = RateBucket::full(2, 0);
    assert!(b.take(2, 10, 0));
    assert!(b.take(2, 10, 0));
    assert!(!b.take(2, 10, 5));
    assert!(b.take(2, 10, 10));
    assert!(!b.take(2, 10, 11));
    // A long pause refills only to the burst.
    assert!(b.take(2, 10, 1_000));
    assert!(b.take(2, 10, 1_000));
    assert!(!b.take(2, 10, 1_000));
}

#[test]
fn coalesce_merges_adjacent_sends_to_one_conn() {
    let send = |c, d: &[u8]| ServerOutput::ClientSend {
        conn: ConnId(c),
        data: d.to_vec(),
        burst: false,
    };
    let out = coalesce(vec![
        send(1, b"a"),
        send(1, b"b"),
        send(2, b"c"),
        ServerOutput::SetSweep { at_mono_ns: 1 },
        send(2, b"d"),
    ]);
    assert_eq!(
        out,
        vec![
            send(1, b"ab"),
            send(2, b"c"),
            ServerOutput::SetSweep { at_mono_ns: 1 },
            send(2, b"d"),
        ]
    );
}

// ---- registration ----

#[test]
fn full_registration_over_bytes() {
    let mut h = H::ready();
    let c = h.open(1);
    h.send(c, "NICK alice\r\nUSER al 0 * :Alice A\r\n");
    let lines = h.take(c);
    assert_eq!(
        lines[0],
        format!(":{S} 001 alice :Welcome to the testnet IRC Network, alice")
    );
    let codes = codes(&lines);
    for code in ["001", "002", "003", "004", "005", "251", "255", "422"] {
        assert!(
            codes.contains(&code.to_string()),
            "missing {code}: {lines:?}"
        );
    }
    let session = h.server.session_of(c).expect("session");
    assert_eq!(session, derive_session_id(h.server.node().origin(), 0));
    let u = h.user(session).expect("in state");
    assert_eq!(
        (u.nick.as_str(), u.ident.as_str(), u.host.as_str()),
        ("alice", "al", "192.0.2.1")
    );
    assert_eq!(u.realname, "Alice A");
    // Registration emits `UserIntroduce`.
    assert!(matches!(
        payloads(&h).last(),
        Some(Payload::UserIntroduce { nick, .. }) if nick == "alice"
    ));
    let info = h.server.clients();
    assert_eq!(info.len(), 1);
    assert!(info[0].registered);
    assert_eq!(info[0].nick.as_deref(), Some("alice"));
    assert_eq!(info[0].session, Some(session));
    // The server's own request answers never reach the host.
    assert!(
        !h.node_out.iter().any(|o| matches!(
            o,
            Output::Created {
                request: Some(_),
                ..
            }
        )),
        "{:?}",
        h.node_out
    );
    assert!(h.server.pending.is_empty());
}

#[test]
fn welcome_burst_has_motd_and_lusers_counts() {
    let mut cfg = ServerConfig::new(S, "testnet");
    cfg.motd = Some(vec!["hello there".into()]);
    let mut h = H::with_cfg(cfg);
    h.advance(300);
    h.client(1, "alice");
    let c = h.open(2);
    h.send(c, "NICK bob\r\nUSER b 0 * :B\r\n");
    let lines = h.take(c);
    assert!(has(&lines, " 375 bob "));
    assert!(has(&lines, " 372 bob :- hello there") || has(&lines, "hello there"));
    assert!(has(&lines, " 376 bob "));
    // 251 counts both users (alice and bob are visible); 255 one local client before bob completes, or two.
    assert!(has(&lines, ":There are 2 users"), "{lines:?}");
}

/// IRCu's `register_user` counts the new client before its burst's `m_lusers`: no `253` for itself, `255` with it,
/// and `m_lusers`' `Highest connection count` notice after `255` (ircu2 cross-check).
#[test]
fn welcome_lusers_count_the_registering_client() {
    let mut h = H::new();
    h.advance(300);
    h.client(1, "alice");
    let c = h.open(2);
    h.send(c, "NICK bob\r\nUSER b 0 * :B\r\n");
    let lines = h.take(c);
    assert!(!has(&lines, " 253 bob "), "{lines:?}");
    let at = lines
        .iter()
        .position(|l| l.contains(" 255 bob :I have 2 clients and 0 servers"))
        .unwrap_or_else(|| panic!("255: {lines:?}"));
    assert_eq!(
        lines.get(at + 1).map(String::as_str),
        Some(&*format!(
            ":{S} NOTICE bob :Highest connection count: 2 (2 clients)"
        )),
        "{lines:?}"
    );
    h.send(c, "LUSERS\r\n");
    let lines = h.take(c);
    assert_eq!(
        lines.last().map(String::as_str),
        Some(&*format!(
            ":{S} NOTICE bob :Highest connection count: 2 (2 clients)"
        )),
        "{lines:?}"
    );
}

/// The welcome's `004` and `005` lines of a fresh client.
fn myinfo_and_isupport() -> Vec<String> {
    let mut h = H::ready();
    let c = h.open(1);
    h.send(c, "NICK alice\r\nUSER al 0 * :Alice A\r\n");
    let mut lines: Vec<String> = h
        .take(c)
        .into_iter()
        .filter(|l| l.contains(" 004 ") || l.contains(" 005 "))
        .collect();
    // VERSION repeats the same 005 lines after its 351.
    h.send(c, "VERSION\r\n");
    let version: Vec<String> = h
        .take(c)
        .into_iter()
        .filter(|l| l.contains(" 005 "))
        .collect();
    assert_eq!(version, lines[1..], "VERSION's 005");
    lines.iter_mut().for_each(|l| {
        if let Some(cut) = l.find(" :are supported") {
            l.truncate(cut);
        }
    });
    lines
}

/// IRCu's `004`/`005` (`client.h` `infousermodes`, `channel.h` `infochanmodes`, `supported.h`), plus `TARGMAX`.
#[test]
fn welcome_004_and_005_golden() {
    let v6 = myinfo_and_isupport();
    assert!(
        v6[0].ends_with(" dioswkgxczIR biklmnopstvrDdRcCuMZz bklov"),
        "{}",
        v6[0]
    );
    assert_eq!(
        v6[1..],
        [
            format!(
                ":{S} 005 alice WHOX WALLCHOPS WALLVOICES USERIP CPRIVMSG CNOTICE SILENCE=25 MODES=6 \
                 MAXCHANNELS=10 MAXBANS=100 NICKLEN=12"
            ),
            format!(
                ":{S} 005 alice MAXNICKLEN=15 TOPICLEN=160 AWAYLEN=160 KICKLEN=160 CHANNELLEN=200 \
                 MAXCHANNELLEN=200 CHANTYPES=# PREFIX=(ov)@+ STATUSMSG=@+ CHANMODES=b,k,l,imnpstrDdRcCuMZ \
                 CASEMAPPING=rfc1459 NETWORK=testnet CLIENTTAGDENY=*"
            ),
            format!(":{S} 005 alice TARGMAX=PRIVMSG:20,NOTICE:20,TAGMSG:20"),
        ]
    );
}

#[test]
fn second_session_id_uses_the_next_counter() {
    let mut h = H::ready();
    let (_, a) = h.client(1, "alice");
    let (_, b) = h.client(2, "bob");
    let origin = h.server.node().origin();
    assert_eq!(a, derive_session_id(origin, 0));
    assert_eq!(b, derive_session_id(origin, 1));
}

#[test]
fn registration_waits_until_the_node_is_ready() {
    let mut h = H::new();
    let c = h.open(1);
    h.send(c, "NICK alice\r\nUSER al 0 * :A\r\n");
    assert_eq!(h.take(c), Vec::<String>::new());
    assert!(h.server.session_of(c).is_none());
    h.advance(300);
    let lines = h.take(c);
    assert!(has(&lines, " 001 alice "), "{lines:?}");
    assert!(h.server.session_of(c).is_some());
}

#[test]
fn nick_collision_is_433_case_insensitive() {
    let mut h = H::ready();
    h.client(1, "Alice");
    let c = h.open(2);
    h.send(c, "NICK aLICE\r\nUSER x 0 * :X\r\n");
    let lines = h.take(c);
    assert_eq!(
        lines,
        vec![format!(":{S} 433 * aLICE :Nickname is already in use.")]
    );
    assert!(h.server.session_of(c).is_none());
    assert_eq!(h.server.state().users.len(), 1);
    // A free nick registers.
    h.send(c, "NICK bob\r\n");
    assert!(has(&h.take(c), " 001 bob "));
}

#[test]
fn rfc1459_casefolding_applies_to_collisions() {
    let mut h = H::ready();
    h.client(1, "a[b]");
    let c = h.open(2);
    h.send(c, "NICK A{B}\r\nUSER x 0 * :X\r\n");
    assert!(has(&h.take(c), " 433 "));
}

#[test]
fn users_without_a_local_connection_are_in_use() {
    let mut h = H::ready();
    let ghost = SessionId(42);
    h.host_inject(InjectOp::Register {
        session: ghost,
        nick: "remote".into(),
        ident: "~r".into(),
        host: "h".into(),
        realname: "R".into(),
        account: None,
        invisible: false,
    });
    assert!(h.user(ghost).is_some());
    assert!(h.server.nick_in_use("REMOTE"));
    let c = h.open(1);
    h.send(c, "NICK remote\r\nUSER x 0 * :X\r\n");
    assert!(has(&h.take(c), " 433 * remote "));
}

#[test]
fn user_mode_8_registers_with_plus_i() {
    let mut h = H::ready();
    let c = h.open(1);
    h.send(c, "NICK inv\r\nUSER x 8 * :X\r\n");
    let d = h.open(2);
    h.send(d, "NICK vis\r\nUSER y 0 * :Y\r\n");
    let inv = h.server.session_of(c).expect("registered");
    let vis = h.server.session_of(d).expect("registered");
    assert_eq!(h.user(inv).map(|u| u.invisible), Some(true));
    assert_eq!(h.user(vis).map(|u| u.invisible), Some(false));
    h.take(c);
    h.send(c, "MODE inv\r\n");
    assert!(has(&h.take(c), " 221 inv +i"));
}

#[test]
fn host_request_answers_pass_through() {
    let mut h = H::ready();
    h.host_inject(InjectOp::Probe { value: 1 });
    assert!(h.node_out.iter().any(|o| matches!(
        o,
        Output::Created {
            request: Some(RequestId(1)),
            ..
        }
    )));
}

#[test]
#[should_panic(expected = "SERVER_REQUEST_BIT")]
fn host_request_ids_with_the_high_bit_are_a_bug() {
    let mut h = H::ready();
    h.input(ServerInput::Node(Input::Inject {
        request: RequestId(SERVER_REQUEST_BIT | 1),
        op: InjectOp::Probe { value: 1 },
    }));
}

#[test]
fn refused_quits_are_counted_not_retried() {
    let mut h = H::ready();
    let (_, sa) = h.client(1, "alice");
    let r = h.server.alloc_request();
    h.server.pending.insert(
        r,
        Pending::Quit {
            session: sa,
            reason: "x".into(),
        },
    );
    h.server.on_refused(r, "halted: test");
    assert_eq!(h.server.counters().refused_quits, 1);
    assert!(h.server.pending_quits.is_empty());
    let r = h.server.alloc_request();
    h.server.pending.insert(
        r,
        Pending::Quit {
            session: sa,
            reason: "x".into(),
        },
    );
    h.server.on_refused(r, "not ready");
    assert_eq!(h.server.counters().refused_quits, 1);
    assert_eq!(h.server.pending_quits, vec![(sa, "x".to_string())]);
}

#[test]
fn refused_registration_answers_notice_and_437_and_waits_for_a_new_nick() {
    let mut h = H::ready();
    let c = h.open(1);
    // Park the registration: pretend the node is not ready so nothing is submitted.
    h.server.ready_override = Some(false);
    h.send(c, "NICK alice\r\nUSER al 0 * :A\r\n");
    let Some(ConnEvent::ReadyToRegister { generation, .. }) =
        h.server.client(c).expect("conn").pending_ready()
    else {
        panic!("pending registration");
    };
    h.server.ready_override = None;
    let r = h.server.alloc_request();
    h.server.pending.insert(
        r,
        Pending::Register {
            conn: c,
            generation,
            session: SessionId(9),
            nick: "alice".into(),
            hydra: None,
        },
    );
    h.server.on_refused(r, "halted: test");
    let out = h.server.take_out();
    h.absorb(out);
    assert_eq!(
        h.take(c),
        vec![
            format!(":{S} NOTICE alice :*** Registration refused: halted: test"),
            format!(":{S} 437 alice alice :halted: test"),
        ]
    );
    // Not retried for the refused generation.
    h.advance(1_500);
    assert_eq!(h.take(c), Vec::<String>::new());
    assert!(h.server.session_of(c).is_none());
    // A new NICK is a new generation and registers.
    h.send(c, "NICK alice2\r\n");
    assert!(has(&h.take(c), " 001 alice2 "));
}

#[test]
fn not_ready_refusal_is_retried_silently() {
    // The server acts as if Ready but the node is still joining: the node refuses "not ready".
    let mut h = H::new();
    h.server.ready_override = Some(true);
    let c = h.open(1);
    h.send(c, "NICK alice\r\nUSER al 0 * :A\r\n");
    assert_eq!(h.take(c), Vec::<String>::new());
    assert!(h.server.pending.is_empty());
    // Back to the node's real phase (Joining): becoming Ready retries the registration.
    h.server.ready_override = None;
    h.server.was_ready = false;
    h.advance(300);
    assert!(has(&h.take(c), " 001 alice "));
}

#[test]
fn command_refusal_answers_437() {
    let mut h = H::ready();
    let (c, session) = h.client(1, "alice");
    // The node checks a reveal against the state: alice is on no such channel.
    h.server.inject(
        c,
        "#chan",
        InjectOp::Reveal {
            session,
            channel: "#chan".into(),
        },
    );
    let out = h.server.take_out();
    h.absorb(out);
    assert_eq!(
        h.take(c),
        vec![format!(":{S} 437 alice #chan :no such channel")]
    );
    assert!(h.server.pending.is_empty());
}

// ---- commands ----

#[test]
fn unknown_commands_are_421() {
    let mut h = H::ready();
    let (c, _) = h.client(1, "alice");
    h.send(c, "FROBNICATE x\r\nXYZZY\r\n");
    assert_eq!(
        h.take(c),
        vec![
            format!(":{S} 421 alice FROBNICATE :Unknown command"),
            format!(":{S} 421 alice XYZZY :Unknown command"),
        ]
    );
}

#[test]
fn unregistered_commands_are_451() {
    let mut h = H::ready();
    let c = h.open(1);
    h.send(c, "JOIN #c\r\n");
    assert!(has(&h.take(c), " 451 "));
}

// ---- pipelined registration ----

/// `lines` has the welcome, then a line ending with `ends`, and no `451`.
fn welcome_then(lines: &[String], ends: &str) {
    assert!(!has(lines, " 451 "), "{lines:?}");
    let welcome = lines.iter().position(|l| l.contains(" 001 "));
    let after = lines.iter().position(|l| l.ends_with(ends));
    assert!(
        matches!((welcome, after), (Some(w), Some(a)) if w < a),
        "{lines:?}"
    );
}

#[test]
fn nick_user_join_in_one_read_joins_after_the_welcome() {
    let mut h = H::ready();
    let c = h.open(1);
    h.send(c, "NICK alice\r\nUSER al 0 * :A\r\nJOIN #c\r\n");
    welcome_then(&h.take(c), ":alice!al@192.0.2.1 JOIN #c");
}

#[test]
fn cap_negotiation_and_join_in_one_read_joins_after_the_welcome() {
    let mut h = H::ready();
    let c = h.open(1);
    h.send(
        c,
        "CAP LS 302\r\nCAP REQ :server-time\r\nNICK alice\r\nUSER al 0 * :A\r\nCAP END\r\nJOIN #c\r\n",
    );
    welcome_then(&h.take(c), ":alice!al@192.0.2.1 JOIN #c");
}

#[test]
fn pipelined_lines_wait_until_the_node_is_ready() {
    let mut h = H::ready();
    let (bob, _) = h.client(2, "bob");
    h.server.ready_override = Some(false);
    let c = h.open(1);
    h.send(
        c,
        "NICK alice\r\nUSER al 0 * :A\r\nJOIN #c\r\nPRIVMSG bob :hi\r\n",
    );
    assert_eq!(h.take(c), Vec::<String>::new());
    h.server.ready_override = None;
    h.advance(1_500);
    welcome_then(&h.take(c), ":alice!al@192.0.2.1 JOIN #c");
    assert_eq!(
        h.take(bob),
        vec![":alice!al@192.0.2.1 PRIVMSG bob :hi".to_string()]
    );
}

#[test]
fn nick_in_use_then_pipelined_lines_run_unregistered_as_ircu() {
    let mut h = H::ready();
    h.client(1, "alice");
    let c = h.open(2);
    // IRCu: 433 for the NICK, 451 for the JOIN sent before a free nick, then NICK bob registers and the JOIN behind
    // it runs registered.
    h.send(
        c,
        "NICK alice\r\nUSER b 0 * :B\r\nJOIN #a\r\nNICK bob\r\nJOIN #b\r\n",
    );
    let lines = h.take(c);
    let at = |needle: &str| {
        lines
            .iter()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no {needle}: {lines:?}"))
    };
    let order = [
        at(" 433 * alice "),
        at(" 451 * "),
        at(" 001 bob "),
        at(":bob!b@192.0.2.2 JOIN #b"),
    ];
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{lines:?}");
    assert!(!has(&lines, "JOIN #a"), "{lines:?}");
}

#[test]
fn a_refused_registration_answers_the_waiting_lines_451() {
    let mut h = H::ready();
    let c = h.open(1);
    h.server.ready_override = Some(false);
    h.send(c, "NICK alice\r\nUSER al 0 * :A\r\nJOIN #c\r\n");
    let Some(ConnEvent::ReadyToRegister { generation, .. }) =
        h.server.client(c).expect("conn").pending_ready()
    else {
        panic!("pending registration");
    };
    h.server.ready_override = None;
    let r = h.server.alloc_request();
    h.server.pending.insert(
        r,
        Pending::Register {
            conn: c,
            generation,
            session: SessionId(9),
            nick: "alice".into(),
            hydra: None,
        },
    );
    h.server.on_refused(r, "halted: test");
    h.server.resume_waiting();
    let out = h.server.take_out();
    h.absorb(out);
    assert_eq!(
        h.take(c),
        vec![
            format!(":{S} NOTICE alice :*** Registration refused: halted: test"),
            format!(":{S} 437 alice alice :halted: test"),
            format!(":{S} 451 alice :You have not registered"),
        ]
    );
    // Not retried, and new lines are not held for it.
    h.advance(1_500);
    h.send(c, "JOIN #d\r\n");
    assert_eq!(
        h.take(c),
        vec![format!(":{S} 451 alice :You have not registered")]
    );
}

#[test]
fn lines_waiting_for_registration_are_bounded_by_excess_flood() {
    let mut h = H::new();
    let c = h.open(1);
    h.send(c, "NICK alice\r\nUSER al 0 * :A\r\n");
    let line = format!("PRIVMSG #c :{}\r\n", "x".repeat(200));
    let mut queued = 0;
    for _ in 0..200 {
        h.send(c, &line);
        queued += line.len() + 2;
        if h.closed.contains_key(&c) {
            break;
        }
        // Over the class's limit reading pauses (the throttle); a host that kept reading hits the hard cap.
        assert_eq!(
            h.gates.get(&c),
            (queued > 1024).then_some(&true),
            "{queued}"
        );
    }
    assert!(queued > crate::flood::hard_cap(1024), "{queued}");
    assert_eq!(h.closed.get(&c).map(String::as_str), Some("Excess Flood"));
    assert!(has(
        &h.take(c),
        "ERROR :Closing Link: alice by hub1.testnet (Excess Flood)"
    ));
}

// ---- views ----

#[test]
fn registration_of_another_client_sends_nothing_to_the_first() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.client(2, "bob");
    assert_eq!(h.take(a), Vec::<String>::new());
}

#[test]
fn joins_are_shown_through_the_view_diff() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    let la = h.take(a);
    assert_eq!(
        la[0],
        "alice!alice@192.0.2.1 JOIN #c".replace("alice!", ":alice!")
    );
    assert!(has(&la, " 353 alice = #c :@alice"), "{la:?}");
    assert!(has(&la, " 366 alice #c "));
    assert_eq!(h.take(b), Vec::<String>::new(), "bob is not in #c");
    h.join(sb, "#C");
    assert_eq!(h.take(a), vec![":bob!bob@192.0.2.2 JOIN #c".to_string()]);
    let lb = h.take(b);
    assert_eq!(lb[0], ":bob!bob@192.0.2.2 JOIN #c");
    assert!(has(&lb, ":@alice bob") || has(&lb, ":bob @alice"), "{lb:?}");
    let info = h.server.clients();
    assert_eq!(info[0].channels, vec!["#c".to_string()]);
}

#[test]
fn hint_reasons_reach_the_view_lines() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.take(b);
    h.host_inject(InjectOp::Kick {
        session: sa,
        channel: "#c".into(),
        target: sb,
        reason: "out".into(),
    });
    assert_eq!(
        h.take(a),
        vec![":alice!alice@192.0.2.1 KICK #c bob :out".to_string()]
    );
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 KICK #c bob :out".to_string()]
    );
    h.host_inject(InjectOp::Mode {
        session: sa,
        channel: "#c".into(),
        changes: vec![ModeChange::Flag {
            flag: ChanFlag::Moderated,
            on: true,
        }],
    });
    assert_eq!(
        h.take(a),
        vec![":alice!alice@192.0.2.1 MODE #c +m".to_string()]
    );
}

#[test]
fn server_time_tags_view_lines() {
    let mut h = H::ready();
    let c = h.open(1);
    h.send(
        c,
        "CAP LS 302\r\nCAP REQ :server-time\r\nNICK alice\r\nUSER a 0 * :A\r\nCAP END\r\n",
    );
    h.take(c);
    let session = h.server.session_of(c).expect("registered");
    h.join(session, "#c");
    let lines = h.take(c);
    assert!(lines[0].starts_with("@time=20"), "{lines:?}");
}

// ---- quit and disconnect ----

#[test]
fn quit_command_quits_and_closes() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.take(b);
    h.send(b, "QUIT :see you\r\n");
    // IRCu sends no `ERROR` to a client on its own QUIT (`s_misc.c` 421-422: "the source knows already").
    let lb = h.take(b);
    assert!(lb.is_empty(), "{lb:?}");
    assert!(h.closed.contains_key(&b));
    assert!(h.user(sb).is_none());
    assert_eq!(
        h.take(a),
        vec![":bob!bob@192.0.2.2 QUIT :Quit: see you".to_string()]
    );
    assert!(h.server.session_of(b).is_none());
    assert_eq!(h.server.clients().len(), 1);
    // The transport's close notice afterwards changes nothing.
    h.input(ServerInput::ClientClosed { conn: b });
    assert_eq!(h.take(a), Vec::<String>::new());
}

#[test]
fn quit_reason_is_sanitized_and_cut() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    let long = "x".repeat(400);
    h.send(b, &format!("QUIT :{long}\r\n"));
    let quit = payloads(&h)
        .into_iter()
        .find_map(|p| match p {
            Payload::UserQuit { reason, .. } => Some(reason),
            _ => None,
        })
        .expect("quit event");
    assert_eq!(quit.len(), QUITLEN);
    assert!(quit.starts_with("Quit: xxx"));
    assert_eq!(clean_reason("a\0b\rc\nd"), "a b c d");
}

#[test]
fn unregistered_quit_just_closes() {
    let mut h = H::ready();
    let c = h.open(1);
    h.send(c, "NICK alice\r\nQUIT :bye\r\n");
    // `m_quit` before registration too: no `ERROR` (`s_misc.c` 421-422).
    assert!(h.take(c).is_empty());
    assert!(h.closed.contains_key(&c));
    assert!(h.server.state().users.is_empty());
}

#[test]
fn disconnect_without_quit_quits_with_connection_closed() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.input(ServerInput::ClientClosed { conn: b });
    assert!(h.user(sb).is_none());
    assert_eq!(
        h.take(a),
        vec![":bob!bob@192.0.2.2 QUIT :Connection closed".to_string()]
    );
    assert!(
        !h.closed.contains_key(&b),
        "already closed by the transport"
    );
}

#[test]
fn quits_while_not_ready_wait_in_pending_quits() {
    let mut h = H::ready();
    let (b, sb) = h.client(2, "bob");
    h.server.ready_override = Some(false);
    h.input(ServerInput::ClientClosed { conn: b });
    assert_eq!(
        h.server.pending_quits,
        vec![(sb, REASON_CONNECTION_CLOSED.to_string())]
    );
    assert!(h.user(sb).is_some());
    // The next sweep sees the node Ready and retries.
    h.server.ready_override = None;
    h.advance(1_300);
    assert!(h.server.pending_quits.is_empty());
    assert!(h.user(sb).is_none());
}

// ---- sweep ----

/// A Ready server that reachable servers do not show for `VISIBILITY_WARN_MS` is reported once, for the host's log, and
/// again when it ends; a shorter gap (a heal, a join by snapshot) is not.
#[test]
fn a_lasting_visibility_gap_warns_once_and_when_it_ends() {
    let mut h = H::ready();
    let warn = super::visibility::VISIBILITY_WARN_MS;
    let gap = (
        std::collections::BTreeSet::from([ServerId(2)]),
        std::collections::BTreeSet::new(),
    );
    h.warnings.clear();
    // A short gap: nothing.
    h.server.visibility_override = Some(gap.clone());
    let base = h.now_ms;
    h.advance(base + warn - 2_000);
    h.server.visibility_override = Some(Default::default());
    h.advance(base + warn + 5_000);
    assert!(h.warnings.is_empty(), "{:?}", h.warnings);
    // A lasting one: one warning naming the server that does not show this one, after the grace.
    h.server.visibility_override = Some(gap);
    let start = h.now_ms;
    h.advance(start + warn - 2_000);
    assert!(h.warnings.is_empty(), "{:?}", h.warnings);
    h.advance(start + 3 * warn);
    assert_eq!(h.warnings.len(), 1, "{:?}", h.warnings);
    let name = h.server.server_name_of(ServerId(2));
    assert!(h.warnings[0].contains("not visible to the network") && h.warnings[0].contains(&name));
    // It ends.
    h.server.visibility_override = Some(Default::default());
    h.advance(start + 3 * warn + 2_000);
    assert_eq!(
        h.warnings[1..],
        ["this server is visible to the network again"]
    );
}

#[test]
fn sweep_reschedules_every_interval() {
    let mut h = H::ready();
    h.advance(1_000);
    assert_eq!(h.timers.get(&ServerTimer::Sweep), Some(&(2_000 * MS)));
    h.advance(2_000);
    assert_eq!(h.timers.get(&ServerTimer::Sweep), Some(&(3_000 * MS)));
}

#[test]
fn sweep_runs_connection_timers() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let idle = h.open(2);
    h.advance(61_000);
    // Registration timeout for the unregistered connection: ircu2 `auth_ping_timeout` (`s_auth.c` 1007-1022),
    // `exit_client_msg(cptr, cptr, &me, "Registration Timeout")`; no nick yet, so `cli_name` is empty.
    assert!(h.closed.contains_key(&idle));
    assert_eq!(
        h.take(idle),
        vec![format!(
            "ERROR :Closing Link:  by {S} (Registration Timeout)"
        )]
    );
    // Keepalive PING after 90 s idle, ping timeout after 180 s.
    h.advance(91_000);
    assert_eq!(h.take(a), vec![format!("PING :{S}")]);
    h.advance(181_000);
    // ircu2 `check_pings` (`ircd.c` 454): `exit_client_msg(cptr, cptr, &me, "Ping timeout")`, so `exit_client`
    // (`s_misc.c` 433-436) writes `Closing Link: <nick> by <me> (<comment>)`.
    assert_eq!(
        h.take(a),
        vec![format!("ERROR :Closing Link: alice by {S} (Ping timeout)")]
    );
    assert!(h.closed.contains_key(&a));
    assert!(h.user(sa).is_none(), "ping timeout quits the session");
}

// ---- frozen views ----

#[test]
fn missing_own_session_freezes_then_closes_after_10s() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let quits_before = payloads(&h).len();
    // The session disappears from the state behind the client's back.
    h.host_inject(InjectOp::Quit {
        session: sa,
        reason: "gone".into(),
    });
    let at = h.now_ms;
    assert_eq!(h.take(a), Vec::<String>::new());
    assert!(h.server.clients()[0].ghost);
    h.advance(at + 9_000);
    assert!(!h.closed.contains_key(&a));
    h.advance(at + 11_000);
    assert_eq!(
        h.take(a),
        vec![format!(
            "ERROR :Closing Link: alice by hub1.testnet ({REASON_SESSION_LOST})"
        )]
    );
    assert_eq!(
        h.closed.get(&a).map(String::as_str),
        Some(REASON_SESSION_LOST)
    );
    assert_eq!(
        payloads(&h).len(),
        quits_before + 1,
        "no quit for a missing session"
    );
}

/// ircu2 `m_nick.c` 495: the collision's exit names `&me` as the killer, and `exit_client` renders it by its real name
/// (`s_misc.c` 433-435: only a killer that `IsServer`, another server, becomes `&his`); the reason keeps the HIS name.
#[test]
fn a_client_killed_by_a_merge_collision_gets_436_and_closing_link_by_this_server() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    // The merge removed the session (a nick collision): it is gone from the state, so nothing is quit.
    h.host_inject(InjectOp::Quit {
        session: sa,
        reason: "gone".into(),
    });
    let quits_before = payloads(&h).len();
    let reason = crate::diff::kill_reason(
        "*.testnet",
        &ircu3_core::merge::KillReason::OverruledByOlderNick,
    );
    h.server.kill_conn(a, &reason);
    let out = h.server.take_out();
    h.absorb(out);
    assert_eq!(
        h.take(a),
        vec![
            format!(":{S} 436 alice alice :Nickname collision KILL"),
            format!(
                "ERROR :Closing Link: alice by {S} (Killed (*.testnet (overruled by older nick)))"
            ),
        ]
    );
    assert_eq!(h.closed.get(&a), Some(&reason));
    assert_eq!(
        payloads(&h).len(),
        quits_before,
        "no quit for a killed session"
    );
}

#[test]
fn reappearing_session_unfreezes() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let c = h.server.conns.get_mut(&a).expect("client");
    c.conn.ghost_since = Some(0);
    h.join(sa, "#c");
    assert!(!h.server.clients()[0].ghost);
    h.advance(h.now_ms + 20_000);
    assert!(!h.closed.contains_key(&a));
}

// ---- messages and deliveries ----

/// Registers a client with the given caps.
fn client_with_caps(h: &mut H, id: u64, nick: &str, caps: &str) -> (ConnId, SessionId) {
    let c = h.open(id);
    h.send(
        c,
        &format!(
            "CAP LS 302\r\nCAP REQ :{caps}\r\nNICK {nick}\r\nUSER {nick} 0 * :R\r\nCAP END\r\n"
        ),
    );
    h.take(c);
    (c, h.server.session_of(c).expect("registered"))
}

/// A message from this server (hub1, always visible).
fn message(from: SessionId, target: MsgTarget, kind: MsgKind, text: &str) -> Message {
    Message {
        origin: OriginId {
            server: ServerId(1),
            incarnation: Incarnation(9),
        },
        msg_seq: 5,
        stamp: Stamp {
            wall_ms: T0 + 1_234,
            counter: 0,
            server: ServerId(1),
            incarnation: Incarnation(9),
        },
        after_seq: 0,
        from,
        target,
        kind,
        text: text.to_string(),
        tags: BTreeMap::from([("+draft/react".to_string(), "x".to_string())]),
    }
}

fn deliver(h: &mut H, m: Message) {
    h.server.node_outputs(vec![Output::Deliver {
        message: m,
        before: None,
    }]);
    h.server.flush_views();
    let out = h.server.take_out();
    h.absorb(out);
}

#[test]
fn channel_delivery_goes_to_shown_members_except_the_sender() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = client_with_caps(&mut h, 2, "bob", "message-tags server-time");
    let (c, _) = h.client(3, "carol");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.take(b);
    deliver(
        &mut h,
        message(
            sa,
            MsgTarget::Channel("#c".into()),
            MsgKind::Privmsg,
            "hi there",
        ),
    );
    assert_eq!(h.take(a), Vec::<String>::new(), "no echo");
    assert_eq!(
        h.take(b),
        vec!["@msgid=1-9-5;time=2026-01-01T00:00:01.234Z :alice!alice@192.0.2.1 PRIVMSG #c :hi there".to_string()]
    );
    assert_eq!(h.take(c), Vec::<String>::new(), "carol is not in #c");
}

#[test]
fn private_delivery_goes_to_the_target_owner() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    deliver(
        &mut h,
        message(sa, MsgTarget::User(sb), MsgKind::Notice, "psst"),
    );
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 NOTICE bob :psst".to_string()]
    );
    assert_eq!(h.take(a), Vec::<String>::new());
}

#[test]
fn tagmsg_only_to_message_tags_clients() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = client_with_caps(&mut h, 2, "bob", "message-tags");
    let (c, sc) = h.client(3, "carol");
    for s in [sa, sb, sc] {
        h.join(s, "#c");
    }
    h.take(a);
    h.take(b);
    h.take(c);
    deliver(
        &mut h,
        message(sa, MsgTarget::Channel("#c".into()), MsgKind::Tagmsg, ""),
    );
    assert_eq!(
        h.take(b),
        vec!["@msgid=1-9-5 :alice!alice@192.0.2.1 TAGMSG #c".to_string()]
    );
    assert_eq!(h.take(c), Vec::<String>::new());
}

#[test]
fn deliveries_from_unknown_senders_are_dropped() {
    let mut h = H::ready();
    let (b, sb) = h.client(2, "bob");
    deliver(
        &mut h,
        message(SessionId(77), MsgTarget::User(sb), MsgKind::Privmsg, "x"),
    );
    assert_eq!(h.take(b), Vec::<String>::new());
    assert_eq!(h.server.counters().dropped_deliveries, 1);
}

#[test]
fn malformed_peer_text_and_tags_are_cleaned() {
    let mut h = H::ready();
    let (_, sa) = h.client(1, "alice");
    let (b, sb) = client_with_caps(&mut h, 2, "bob", "message-tags");
    let mut m = message(sa, MsgTarget::User(sb), MsgKind::Privmsg, "a\r\nQUIT :x");
    m.tags.insert("+bad key".into(), "v".into());
    deliver(&mut h, m);
    assert_eq!(
        h.take(b),
        vec!["@msgid=1-9-5 :alice!alice@192.0.2.1 PRIVMSG bob :a  QUIT :x".to_string()]
    );
}

#[test]
fn own_message_via_submit_reaches_other_members() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.take(b);
    let r = h.server.submit_message(
        a,
        MsgTarget::Channel("#c".into()),
        MsgKind::Privmsg,
        "hello".into(),
        BTreeMap::new(),
    );
    assert_eq!(r, Ok(()));
    h.server.flush_views();
    let out = h.server.take_out();
    h.absorb(out);
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 PRIVMSG #c :hello".to_string()]
    );
    assert_eq!(h.take(a), Vec::<String>::new());
}

#[test]
fn can_send_rules() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (_, sb) = h.client(2, "bob");
    let chan = MsgTarget::Channel("#c".into());
    assert_eq!(h.server.can_send(sa, &chan), Err(CannotSend::NoSuchChannel));
    h.join(sa, "#c");
    // New channels have no modes (IRCu): outsiders may send.
    assert_eq!(h.server.can_send(sa, &chan), Ok(()));
    assert_eq!(h.server.can_send(sb, &chan), Ok(()));
    let mode = |h: &mut H, changes| {
        h.host_inject(InjectOp::Mode {
            session: sa,
            channel: "#c".into(),
            changes,
        })
    };
    // +n: outsiders cannot send.
    mode(
        &mut h,
        vec![ModeChange::Flag {
            flag: ChanFlag::NoExternal,
            on: true,
        }],
    );
    assert_eq!(
        h.server.can_send(sb, &chan),
        Err(CannotSend::CannotSendToChan)
    );
    h.join(sb, "#c");
    assert_eq!(h.server.can_send(sb, &chan), Ok(()));
    // +m: only op/voice.
    mode(
        &mut h,
        vec![ModeChange::Flag {
            flag: ChanFlag::Moderated,
            on: true,
        }],
    );
    assert_eq!(
        h.server.can_send(sb, &chan),
        Err(CannotSend::CannotSendToChan)
    );
    assert_eq!(h.server.can_send(sa, &chan), Ok(()), "op");
    mode(
        &mut h,
        vec![ModeChange::Voice {
            target: sb,
            on: true,
        }],
    );
    assert_eq!(h.server.can_send(sb, &chan), Ok(()));
    mode(
        &mut h,
        vec![
            ModeChange::Voice {
                target: sb,
                on: false,
            },
            ModeChange::Flag {
                flag: ChanFlag::Moderated,
                on: false,
            },
            ModeChange::Ban {
                mask: "BOB!*@*".into(),
                on: true,
            },
        ],
    );
    assert_eq!(
        h.server.can_send(sb, &chan),
        Err(CannotSend::CannotSendToChan),
        "banned"
    );
    let except = vec![ModeChange::Except {
        mask: "*!bob@*".into(),
        on: true,
    }];
    // Ban exceptions are off by default: the except is not applied.
    mode(&mut h, except.clone());
    assert_eq!(
        h.server.can_send(sb, &chan),
        Err(CannotSend::CannotSendToChan),
        "no exceptions"
    );
    h.set_exceptions(1, true);
    mode(&mut h, except);
    assert_eq!(h.server.can_send(sb, &chan), Ok(()), "excepted");
    // Turned off again: the entry is kept but exempts nobody.
    h.set_exceptions(2, false);
    assert_eq!(h.server.state().channels["#c"].excepts.len(), 1);
    assert_eq!(
        h.server.can_send(sb, &chan),
        Err(CannotSend::CannotSendToChan),
        "exceptions off again"
    );
    h.set_exceptions(3, true);
    // -n: outsiders may send unless banned.
    let (_, sc) = h.client(3, "carol");
    mode(
        &mut h,
        vec![ModeChange::Flag {
            flag: ChanFlag::NoExternal,
            on: false,
        }],
    );
    assert_eq!(h.server.can_send(sc, &chan), Ok(()));
    // Users.
    assert_eq!(h.server.can_send(sa, &MsgTarget::User(sb)), Ok(()));
    assert_eq!(
        h.server.can_send(sa, &MsgTarget::User(SessionId(1))),
        Err(CannotSend::NoSuchNick)
    );
    assert_eq!(
        h.server.can_send(SessionId(1), &MsgTarget::User(sb)),
        Err(CannotSend::NotRegistered)
    );
    let _ = a;
}

#[test]
fn split_users_are_no_such_nick() {
    let (mut h, [(_, sa), _], far) = peer_user_setup();
    hide_hub2(&mut h);
    assert_eq!(
        h.server.can_send(sa, &MsgTarget::User(far)),
        Err(CannotSend::NoSuchNick)
    );
    assert_eq!(h.server.find_user("far"), None);
    assert!(!h.server.nick_in_use("far"));
    assert_eq!(h.server.find_user("ALICE"), Some(sa));
}

/// Until the Netsplit a user of a silent server stays: messages to it are accepted and its nick is in use.
#[test]
fn users_of_a_silent_server_stay_until_the_netsplit() {
    let (mut h, [(_, sa), _], far) = peer_user_setup();
    h.advance(h.now_ms + 400);
    assert!(
        !h.server.visible().contains(&ServerId(2)),
        "hub2 not visible"
    );
    assert_eq!(h.server.can_send(sa, &MsgTarget::User(far)), Ok(()));
    assert_eq!(h.server.find_user("far"), Some(far));
    assert!(h.server.nick_in_use("far"));
}

#[test]
fn submit_message_checks_size_rate_and_registration() {
    let mut cfg = ServerConfig::new(S, "testnet");
    cfg.msg_rate_limit = true;
    cfg.msg_burst = 2;
    cfg.msg_refill_ms = 1_000;
    let mut h = H::with_cfg(cfg);
    h.advance(300);
    let (a, _) = h.client(1, "alice");
    let (_, sb) = h.client(2, "bob");
    let send = |h: &mut H, text: String| {
        h.server.submit_message(
            a,
            MsgTarget::User(sb),
            MsgKind::Privmsg,
            text,
            BTreeMap::new(),
        )
    };
    assert_eq!(send(&mut h, "x".repeat(1025)), Err(CannotSend::TooLong));
    assert_eq!(send(&mut h, "1".into()), Ok(()));
    assert_eq!(send(&mut h, "2".into()), Ok(()));
    assert_eq!(send(&mut h, "3".into()), Err(CannotSend::RateLimited));
    assert_eq!(h.server.counters().rate_limited, 1);
    h.advance(h.now_ms + 1_000);
    h.server.now = t(h.now_ms);
    assert_eq!(send(&mut h, "4".into()), Ok(()));
    let unregistered = h.open(9);
    assert_eq!(
        h.server.submit_message(
            unregistered,
            MsgTarget::User(sb),
            MsgKind::Privmsg,
            "x".into(),
            BTreeMap::new()
        ),
        Err(CannotSend::NotRegistered)
    );
}

#[test]
fn cannot_send_replies() {
    let r = |e: CannotSend| {
        String::from_utf8(e.reply(S, "me", "#c").format().expect("fmt")).expect("utf8")
    };
    assert_eq!(
        r(CannotSend::CannotSendToChan),
        format!(":{S} 404 me #c :Cannot send to channel\r\n")
    );
    assert_eq!(
        r(CannotSend::NoSuchChannel),
        format!(":{S} 403 me #c :No such channel\r\n")
    );
    assert_eq!(
        r(CannotSend::NoSuchNick),
        format!(":{S} 401 me #c :No such nick\r\n")
    );
    assert!(r(CannotSend::TooLong).contains(" 417 me "));
    assert!(r(CannotSend::NotRegistered).contains(" 451 "));
    assert!(r(CannotSend::RateLimited).contains("NOTICE me :"));
}

// ---- split-hidden origins ----

const FAR: SessionId = SessionId(0x2000);

/// hub1 (3 hubs, rules v1: no channels) with local clients alice and bob, and `far`, a user of hub2 while hub2 is
/// visible.
fn peer_user_setup() -> (H, [(ConnId, SessionId); 2], SessionId) {
    let mut h = H::with_node(node_cfg_n(3), ServerConfig::new(S, "testnet"));
    h.advance(20);
    assert!(h.server.ready());
    let alice = h.client(1, "alice");
    let bob = h.client(2, "bob");
    establish(&mut h, 1, 2);
    h.now_ms = 30;
    beacon(&mut h, 1, 2, 1);
    h.advance(60);
    assert!(h.server.visible().contains(&ServerId(2)), "hub2 visible");
    let mut connect = peer_event(
        2,
        1,
        56,
        Payload::UserConnect {
            session: FAR,
            nick: "far".into(),
            ident: "~f".into(),
            host: "far.host".into(),
        },
    );
    connect.session = Some((FAR, ircu3_core::ids::Generation(0)));
    frame(&mut h, 1, &Frame::Event(connect));
    assert!(h.user(FAR).is_some(), "far is in the state");
    (h, [alice, bob], FAR)
}

/// hub2 stops beaconing and leaves the visible set; hub1 partitions it off and the Netsplit removes its users.
fn hide_hub2(h: &mut H) {
    h.advance(h.now_ms + 400);
    assert!(!h.server.visible().contains(&ServerId(2)), "hub2 hidden");
    assert!(h.user(FAR).is_some(), "shown until the Netsplit");
    h.advance(h.now_ms + 3_000);
    assert!(!h.server.shown().contains(&ServerId(2)));
    assert!(h.user(FAR).is_none());
}

fn from_hub2(mut m: Message) -> Message {
    m.origin = peer_origin(2);
    m.stamp = peer_stamp(2, 1_234);
    m
}

#[test]
fn visible_peer_messages_are_delivered() {
    let (mut h, [(a, sa), _], far) = peer_user_setup();
    h.take(a);
    let to_user = message(far, MsgTarget::User(sa), MsgKind::Privmsg, "psst");
    deliver(&mut h, from_hub2(to_user));
    assert_eq!(
        h.take(a),
        vec![":far!~f@far.host PRIVMSG alice :psst".to_string()]
    );
    assert_eq!(h.server.counters().dropped_hidden, 0);
}

#[test]
fn hidden_origin_private_messages_are_not_delivered() {
    let (mut h, [(a, sa), (b, sb)], far) = peer_user_setup();
    hide_hub2(&mut h);
    h.take(a);
    h.take(b);
    // Origin hub2 is hidden: dropped, whoever `from` claims to be (also a visible local user).
    deliver(
        &mut h,
        from_hub2(message(far, MsgTarget::User(sa), MsgKind::Privmsg, "x")),
    );
    deliver(
        &mut h,
        from_hub2(message(sb, MsgTarget::User(sa), MsgKind::Privmsg, "y")),
    );
    assert_eq!(h.take(a), Vec::<String>::new());
    assert_eq!(h.server.counters().dropped_hidden, 2);
}

#[test]
fn split_sender_private_messages_are_not_delivered() {
    let (mut h, [(a, _), (b, sb)], far) = peer_user_setup();
    hide_hub2(&mut h);
    h.take(a);
    h.take(b);
    // A visible origin (this server) naming a sender the Netsplit removed.
    deliver(
        &mut h,
        message(far, MsgTarget::User(sb), MsgKind::Notice, "y"),
    );
    assert_eq!(h.take(b), Vec::<String>::new());
    assert_eq!(h.server.counters().dropped_deliveries, 1);
}

#[test]
fn hidden_origin_channel_messages_are_not_delivered() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.take(b);
    // hub2 is not visible here (not even a member): its channel message is dropped although `from` is visible.
    let m = message(sa, MsgTarget::Channel("#c".into()), MsgKind::Privmsg, "x");
    deliver(&mut h, from_hub2(m));
    assert_eq!(h.take(b), Vec::<String>::new());
    assert_eq!(h.server.counters().dropped_hidden, 1);
    // The same message from this server is delivered.
    let m = message(sa, MsgTarget::Channel("#c".into()), MsgKind::Privmsg, "x");
    deliver(&mut h, m);
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 PRIVMSG #c :x".to_string()]
    );
}

// ---- settling ----

#[test]
fn not_ready_flush_resets_the_deferral() {
    let mut h = H::ready();
    let _ = h.client(1, "alice");
    h.server.settling_since = Some(h.now_ms * MS);
    h.server.ready_override = Some(false);
    h.server.flush_views();
    assert_eq!(h.server.settling_since, None);
}

#[test]
fn hint_events_are_capped_then_the_flush_diffs_without_hints() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let probe = peer_event(2, 1, 0, Payload::Probe { value: 1 });
    h.server.add_hints(&vec![probe.clone(); MAX_HINT_EVENTS]);
    assert_eq!(h.server.hint_events.len(), MAX_HINT_EVENTS);
    assert!(!h.server.hints_overflow);
    h.server.add_hints(std::slice::from_ref(&probe));
    assert!(h.server.hint_events.is_empty());
    assert!(h.server.hints_overflow);
    h.server.add_hints(std::slice::from_ref(&probe));
    assert!(h.server.hint_events.is_empty(), "nothing kept past the cap");
    // The next flush still brings the view up to date, and the hints start afresh.
    h.join(sa, "#c");
    assert!(has(&h.take(a), "JOIN #c"));
    assert!(!h.server.hints_overflow);
    assert!(h.server.hint_events.is_empty());
}

#[test]
fn flush_when_not_settling_resets_the_deferral() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.server.settling_since = Some(h.now_ms * MS);
    h.join(sa, "#c");
    assert!(has(&h.take(a), "JOIN #c"));
    assert_eq!(h.server.settling_since, None);
}

#[test]
fn views_wait_while_not_ready() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    // A state change the server knows about while it acts as if the node were not Ready.
    let now = h.server.now;
    let out = h.server.node.handle(
        now,
        Input::Inject {
            request: RequestId(500),
            op: InjectOp::Join {
                session: sa,
                channel: "#c".into(),
                key: None,
            },
        },
    );
    h.server.node_outputs(out);
    h.server.take_out();
    h.server.ready_override = Some(false);
    h.server.dirty = true;
    h.server.flush_views();
    assert_eq!(h.server.take_out(), Vec::new());
    assert!(h.server.dirty, "still pending");
    h.server.ready_override = None;
    h.server.flush_views();
    let out = h.server.take_out();
    h.absorb(out);
    assert!(has(&h.take(a), "JOIN #c"));
}

fn peer_origin(s: u32) -> OriginId {
    OriginId {
        server: ServerId(s),
        incarnation: Incarnation(100 + u64::from(s)),
    }
}

fn peer_stamp(s: u32, ms: u64) -> Stamp {
    Stamp {
        wall_ms: T0 + ms,
        counter: 0,
        server: ServerId(s),
        incarnation: Incarnation(100 + u64::from(s)),
    }
}

fn peer_event(s: u32, seq: u64, ms: u64, payload: Payload) -> Event {
    Event {
        origin: peer_origin(s),
        seq,
        stamp: peer_stamp(s, ms),
        session: None,
        payload,
    }
}

fn frame(h: &mut H, link: u64, f: &Frame) {
    h.input(ServerInput::Node(Input::Bytes {
        link: LinkId(link),
        data: f.encode(),
    }));
}

fn establish(h: &mut H, link: u64, peer: u32) {
    h.input(ServerInput::Node(Input::LinkUp {
        link: LinkId(link),
        peer: ServerId(peer),
    }));
    // The peer's version preamble comes before its Hello.
    h.input(ServerInput::Node(Input::Bytes {
        link: LinkId(link),
        data: ircu3_node::frame::Preamble::ours(ircu3_node::frame::ProtocolRange::BUILD).encode(),
    }));
    let hello = Hello {
        server: ServerId(peer),
        incarnation: Incarnation(100 + u64::from(peer)),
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
    frame(h, link, &Frame::Hello(hello));
}

fn beacon(h: &mut H, link: u64, s: u32, beacon_no: u64) {
    // A fixed clock (as the node's own tests): the beacon advances no frontier.
    let hlc = Stamp {
        counter: u32::try_from(beacon_no).expect("small"),
        ..peer_stamp(s, 5)
    };
    frame(
        h,
        link,
        &Frame::Digest(Digest::from(Beacon {
            origin: peer_origin(s),
            beacon_no,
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
}

#[test]
fn view_flush_is_deferred_while_the_node_settles() {
    // hub1 hosts the client; hub2 is visible; hub3 excluded hub2 at cutoff 0, so hub2's next event is unplaced and
    // the node settles (as in the node's own settling test).
    let mut h = H::with_node(node_cfg_n(3), ServerConfig::new(S, "testnet"));
    h.advance(20);
    assert!(h.server.ready());
    let (a, sa) = h.client(1, "alice");
    establish(&mut h, 1, 2);
    establish(&mut h, 2, 3);
    h.now_ms = 30;
    beacon(&mut h, 1, 2, 1);
    h.advance(60);
    assert!(h.server.visible().contains(&ServerId(2)), "hub2 visible");
    let exclude = Payload::Exclude {
        origin: peer_origin(2),
        cutoff_seq: 0,
        votes: 2,
        lowest_hub: ServerId(1),
    };
    frame(&mut h, 2, &Frame::Event(peer_event(3, 1, 55, exclude)));
    frame(
        &mut h,
        1,
        &Frame::Event(peer_event(2, 1, 56, Payload::Probe { value: 1 })),
    );
    assert!(h.server.node().settling());
    h.host_inject(InjectOp::NickChange {
        session: sa,
        nick: "alice2".into(),
    });
    assert_eq!(h.user(sa).map(|u| u.nick.as_str()), Some("alice2"));
    assert_eq!(h.take(a), Vec::<String>::new(), "deferred while settling");
    assert!(h.server.settling_since.is_some());
    // hub2 stops beaconing: it leaves the visible set, the node no longer settles and the view flushes.
    h.advance(400);
    assert!(!h.server.node().settling());
    assert_eq!(
        h.take(a),
        vec![":alice!alice@192.0.2.1 NICK alice2".to_string()]
    );
}

#[test]
fn settling_deferral_is_capped() {
    // The same settling setup with a 40 ms cap: once a deferral is that old the flush goes out although the node
    // still settles.
    let mut cfg = ServerConfig::new(S, "testnet");
    cfg.settle_defer_ms = 40;
    let mut h = H::with_node(node_cfg_n(3), cfg);
    h.advance(20);
    let (a, sa) = h.client(1, "alice");
    establish(&mut h, 1, 2);
    establish(&mut h, 2, 3);
    h.now_ms = 30;
    beacon(&mut h, 1, 2, 1);
    h.advance(60);
    assert!(h.server.visible().contains(&ServerId(2)));
    let exclude = Payload::Exclude {
        origin: peer_origin(2),
        cutoff_seq: 0,
        votes: 2,
        lowest_hub: ServerId(1),
    };
    frame(&mut h, 2, &Frame::Event(peer_event(3, 1, 55, exclude)));
    frame(
        &mut h,
        1,
        &Frame::Event(peer_event(2, 1, 56, Payload::Probe { value: 1 })),
    );
    assert!(h.server.node().settling());
    h.server.settling_since = Some((h.now_ms - 39) * MS);
    h.host_inject(InjectOp::NickChange {
        session: sa,
        nick: "alice2".into(),
    });
    assert!(h.server.node().settling());
    assert_eq!(h.take(a), Vec::<String>::new(), "39 ms: still deferred");
    h.server.settling_since = Some((h.now_ms - 40) * MS);
    h.host_inject(InjectOp::Probe { value: 9 });
    assert!(h.server.node().settling());
    assert_eq!(
        h.take(a),
        vec![":alice!alice@192.0.2.1 NICK alice2".to_string()]
    );
}

// ---- SASL ----

#[test]
fn sasl_abort_while_pending_is_passed_on_as_auth_cancel() {
    let mut h = H::ready();
    let c = h.open(1);
    h.send(
        c,
        "CAP REQ :sasl\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE AGFsaWNlAHB3\r\n",
    );
    let attempt = match h.auth.as_slice() {
        [(conn, attempt, _)] if *conn == c => *attempt,
        other => panic!("one request: {other:?}"),
    };
    h.send(c, "AUTHENTICATE *\r\nAUTHENTICATE PLAIN\r\n");
    assert_eq!(h.cancels, vec![(c, attempt)]);
    assert_eq!(h.auth.len(), 1, "no second request while the first is owed");
    assert!(has(&h.take(c), " 904 * :SASL authentication failed"));
}

// ---- serde ----

#[test]
fn server_serde_roundtrip_keeps_working() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.take(a);
    // Postcard, as the node's own persistence (JSON cannot key maps by `OriginId`).
    let bin = ircu3_core::encoding::encode(&h.server);
    let decoded: Server = ircu3_core::encoding::decode(&bin).expect("deserialize");
    // Views equal to their projection are not serialized: a decoded server runs only once restored.
    let node = h.server.node().config().clone();
    let cfg = h.server.config().clone();
    h.server = Server::restore(decoded, node, cfg).expect("restore");
    h.join(sb, "#c");
    assert_eq!(h.take(a), vec![":bob!bob@192.0.2.2 JOIN #c".to_string()]);
    assert!(has(&h.take(b), "JOIN #c"));
    assert_eq!(h.server.clients().len(), 2);
}

#[test]
fn server_names_come_from_member_names() {
    // A short member name is `<member>.<network>`; ours too, whatever name the host's config carried: every node
    // shows a server by the one name its member name gives.
    let h = H::with_node(
        node_cfg_n(2),
        ServerConfig::new("irc.hub1.example", "testnet"),
    );
    assert_eq!(h.server.config().server_name, "hub1.testnet");
    assert_eq!(h.server.server_name_of(ServerId(1)), "hub1.testnet");
    assert_eq!(h.server.server_name_of(ServerId(2)), "hub2.testnet");
    // Not a member (never in the state: the node drops such origins): the id stands in for the name.
    assert_eq!(h.server.server_name_of(ServerId(9)), "9.testnet");
    // A full DNS member name is the server name itself, ours or another's.
    let dotted = |me: u32| {
        let mut node = node_cfg_n(3);
        let name = |i: u32| match i {
            1 => "Oslo.NO.EU.UnderNet.org".to_string(),
            2 => "hub2.example.net".to_string(),
            _ => format!("hub{i}"),
        };
        for m in &mut node.network.members {
            m.name = name(m.id.0);
        }
        for l in &mut node.network.links {
            for end in [&mut l.a, &mut l.b] {
                let id: u32 = end.trim_start_matches("hub").parse().expect("hub<n>");
                *end = name(id);
            }
        }
        node.server_name = name(me);
        node.server_id = ServerId(me);
        node
    };
    for me in [1, 2] {
        let h = H::with_node(dotted(me), ServerConfig::new("x", "testnet"));
        let ours = if me == 1 {
            "Oslo.NO.EU.UnderNet.org"
        } else {
            "hub2.example.net"
        };
        assert_eq!(h.server.config().server_name, ours);
        assert_eq!(
            h.server.server_name_of(ServerId(1)),
            "Oslo.NO.EU.UnderNet.org"
        );
        assert_eq!(h.server.server_name_of(ServerId(2)), "hub2.example.net");
        assert_eq!(h.server.server_name_of(ServerId(3)), "hub3.testnet");
    }
}

// ---- hot-reload handover ----

impl H {
    /// This server put through the handover codec and restored on its own configs; the host's view (timers, unread
    /// output, auth requests) is carried over as a runtime carries it.
    fn handed_over(&self) -> H {
        let blob = crate::handover::encode(&self.server).expect("encode");
        let server = Server::restore(
            crate::handover::decode(&blob).expect("decode"),
            self.server.node().config().clone(),
            self.server.config().clone(),
        )
        .expect("restore");
        H {
            server,
            now_ms: self.now_ms,
            timers: self.timers.clone(),
            rx: self.rx.clone(),
            closed: self.closed.clone(),
            node_out: self.node_out.clone(),
            auth: self.auth.clone(),
            cancels: self.cancels.clone(),
            gates: self.gates.clone(),
            next_host_request: self.next_host_request,
            warnings: self.warnings.clone(),
        }
    }
}

/// `AUTHENTICATE` payload of PLAIN `carol` with a password long enough to need two chunks (404 base64 bytes).
fn long_plain_payload() -> String {
    use base64::Engine as _;
    let raw = format!("\0carol\0{}", "p".repeat(294));
    base64::engine::general_purpose::STANDARD.encode(raw)
}

/// The traffic after a cut that left a partial line and a SASL exchange mid-chunk: what every connection received.
fn finish_after_cut(h: &mut H, (a, b, c): (ConnId, ConnId, ConnId)) -> Vec<Vec<String>> {
    h.send(b, "lo there\r\n");
    h.send(a, "PRIVMSG #c :bye\r\n");
    let payload = long_plain_payload();
    h.send(c, &format!("AUTHENTICATE {}\r\n", &payload[400..]));
    let (conn, attempt, _) = h.auth.pop().expect("auth request after the last chunk");
    h.input(ServerInput::AuthResult {
        conn,
        attempt,
        result: AuthResult::Success {
            account: "carol".into(),
            account_id: 0,
            account_flags: 0,
            oper: None,
        },
    });
    h.send(c, "NICK carol\r\nUSER c 0 * :C\r\nCAP END\r\nJOIN #c\r\n");
    h.advance(h.now_ms + 3 * SEC_MS);
    [a, b, c].iter().map(|&conn| h.take(conn)).collect()
}

#[test]
fn handover_mid_line_and_mid_sasl_continues_identically() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    let c = h.open(3);
    let payload = long_plain_payload();
    assert_eq!(payload.len(), 404);
    h.send(
        c,
        &format!(
            "CAP LS 302\r\nCAP REQ :sasl\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE {}\r\n",
            &payload[..400]
        ),
    );
    h.send(b, "PRIVMSG #c :hel");
    for conn in [a, b, c] {
        h.take(conn);
    }
    assert!(h.auth.is_empty(), "the exchange is still collecting chunks");
    let mut twin = h.handed_over();
    let want = finish_after_cut(&mut h, (a, b, c));
    let got = finish_after_cut(&mut twin, (a, b, c));
    assert_eq!(got, want);
    assert!(has(&want[0], "PRIVMSG #c :hello there"), "{want:?}");
    assert!(has(&want[2], " 903 "), "{want:?}");
    assert_eq!(
        crate::handover::encode(&twin.server).expect("encode"),
        crate::handover::encode(&h.server).expect("encode"),
        "same state afterwards"
    );
}

#[test]
fn restore_replaces_the_configs() {
    let h = H::ready();
    let mut node = h.server.node().config().clone();
    node.ack_timeout_ms += 1;
    let mut cfg = h.server.config().clone();
    cfg.sweep_interval_ms += 1;
    let blob = crate::handover::encode(&h.server).expect("encode");
    let server = Server::restore(
        crate::handover::decode(&blob).expect("decode"),
        node.clone(),
        cfg.clone(),
    )
    .expect("restore");
    assert_eq!(server.node().config(), &node);
    assert_eq!(server.config(), &cfg);
    assert_eq!(server.node().origin(), h.server.node().origin());
}

/// A server whose node advertises the unreleased rules version (`NodeConfig::allow_unreleased_rules`), so a rules
/// version above the initial one can be active.
fn unreleased() -> H {
    let mut node = node_cfg();
    node.allow_unreleased_rules = true;
    node.max_rules_version = rules::UNRELEASED_MAX_RULES;
    H::with_node(node, ServerConfig::new(S, "testnet"))
}

#[test]
fn restore_refuses_another_identity_or_lower_rules() {
    let refused = |h: &H, change: &dyn Fn(&mut NodeConfig)| {
        let mut node = h.server.node().config().clone();
        change(&mut node);
        Server::restore(h.server.clone(), node, h.server.config().clone()).expect_err("refused")
    };
    let mut h = unreleased();
    h.advance(300);
    assert_eq!(h.server.state().rules_version, rules::UNRELEASED_MAX_RULES);
    assert!(matches!(
        refused(&h, &|n| n.server_id = ServerId(9)),
        RestoreError::Identity {
            what: "server id",
            ..
        }
    ));
    assert!(matches!(
        refused(&h, &|n| n.server_name = "hub9".into()),
        RestoreError::Identity {
            what: "server name",
            ..
        }
    ));
    assert!(matches!(
        refused(&h, &|n| n.network.name = "other".into()),
        RestoreError::Identity {
            what: "network name",
            ..
        }
    ));
    assert!(matches!(
        refused(&h, &|n| n.admin_key = None),
        RestoreError::Identity {
            what: "network admin key",
            ..
        }
    ));
    let active = h.server.state().rules_version;
    assert_eq!(
        refused(&h, &|n| n.max_rules_version = active - 1),
        RestoreError::RulesBelowActive {
            active,
            supported: active - 1
        }
    );
    // Not Ready yet: the initial rules active, but the old config advertised more.
    let fresh = unreleased();
    let advertised = fresh.server.node().config().max_rules_version;
    assert!(fresh.server.state().rules_version < advertised);
    assert_eq!(
        refused(&fresh, &|n| n.max_rules_version = advertised - 1),
        RestoreError::RulesBelowAdvertised {
            advertised,
            supported: advertised - 1
        }
    );
}

#[test]
fn restore_may_allow_a_rules_downgrade_below_the_advertised_version_only() {
    let lower = |h: &H, by: u16| {
        let mut node = h.server.node().config().clone();
        node.max_rules_version -= by;
        node
    };
    // The initial rules active, more advertised: the override lets a lower (but not below active) version through.
    let fresh = unreleased();
    let advertised = fresh.server.node().config().max_rules_version;
    let server = Server::restore_with(
        fresh.server.clone(),
        lower(&fresh, 1),
        fresh.server.config().clone(),
        true,
    )
    .expect("downgrade allowed");
    assert_eq!(server.node().config().max_rules_version, advertised - 1);
    assert!(matches!(
        Server::restore_with(
            fresh.server.clone(),
            lower(&fresh, 1),
            fresh.server.config().clone(),
            false,
        ),
        Err(RestoreError::RulesBelowAdvertised { .. })
    ));
    // Below the active version stays refused.
    let mut h = unreleased();
    h.advance(300);
    let active = h.server.state().rules_version;
    let mut node = h.server.node().config().clone();
    node.max_rules_version = active - 1;
    assert_eq!(
        Server::restore_with(h.server.clone(), node, h.server.config().clone(), true)
            .expect_err("refused"),
        RestoreError::RulesBelowActive {
            active,
            supported: active - 1
        }
    );
}

// ---- hot-reload handover: projected views ----

/// The server decoded from its handover blob, not yet restored.
fn decoded(h: &H) -> Server {
    crate::handover::decode(&crate::handover::encode(&h.server).expect("encode")).expect("decode")
}

#[test]
fn views_equal_to_their_projection_travel_as_projected_and_are_recomputed() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    let shown_a = h
        .server
        .client(a)
        .and_then(|c| c.shown.clone())
        .expect("a view");
    assert!(shown_a.channels.contains_key("#c"));
    let back = decoded(&h);
    assert_eq!(back.projected_views, BTreeSet::from([sa, sb]));
    assert!(
        back.client(a).expect("a").shown.is_none(),
        "not in the blob"
    );
    assert!(
        back.client(b).expect("b").shown.is_none(),
        "not in the blob"
    );
    // Restoring recomputes them: the successor continues exactly like the original.
    let mut twin = h.handed_over();
    assert!(twin.server.projected_views.is_empty());
    assert_eq!(
        twin.server.client(a).and_then(|c| c.shown.clone()),
        Some(shown_a)
    );
    for x in [&mut h, &mut twin] {
        x.send(a, "PRIVMSG #c :after\r\nPART #c\r\n");
    }
    assert_eq!(twin.take(b), h.take(b));
    assert_eq!(
        crate::handover::encode(&twin.server).expect("encode"),
        crate::handover::encode(&h.server).expect("encode"),
    );
}

#[test]
fn a_view_that_differs_from_its_projection_travels_whole() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    // Flushes held: bob's join is in the state but not yet shown to anyone.
    let out = h.server.hold_views(true);
    h.absorb(out);
    h.join(sb, "#c");
    let shown_a = h
        .server
        .client(a)
        .and_then(|c| c.shown.clone())
        .expect("a view");
    assert_ne!(
        crate::view::project(h.server.state(), h.server.node().shown(), sa).as_ref(),
        Some(&shown_a),
        "stale"
    );
    let back = decoded(&h);
    assert!(!back.projected_views.contains(&sa), "checked, not assumed");
    assert_eq!(back.client(a).expect("a").shown.as_ref(), Some(&shown_a));
    let mut twin = h.handed_over();
    for x in [&mut h, &mut twin] {
        let out = x.server.hold_views(false);
        x.absorb(out);
    }
    let lines = h.take(a);
    assert!(has(&lines, "JOIN #c"), "{lines:?}");
    assert_eq!(twin.take(a), lines);
    assert_eq!(twin.take(b), h.take(b));
}

#[test]
fn decoding_and_encoding_again_keeps_projected_views_projected() {
    let mut h = H::ready();
    let (_, sa) = h.client(1, "alice");
    h.join(sa, "#c");
    let blob = crate::handover::encode(&h.server).expect("encode");
    let back: Server = crate::handover::decode(&blob).expect("decode");
    assert_eq!(crate::handover::encode(&back).expect("encode"), blob);
}

#[test]
fn restoring_a_restored_server_changes_nothing() {
    let mut h = H::ready();
    let (_, sa) = h.client(1, "alice");
    h.join(sa, "#c");
    let (node, cfg) = (h.server.node().config().clone(), h.server.config().clone());
    let once = Server::restore(decoded(&h), node.clone(), cfg.clone()).expect("restore");
    let twice = Server::restore(once.clone(), node, cfg).expect("restore again");
    assert_eq!(
        crate::handover::encode(&twice).expect("encode"),
        crate::handover::encode(&once).expect("encode")
    );
    assert_eq!(
        crate::handover::encode(&once).expect("encode"),
        crate::handover::encode(&h.server).expect("encode")
    );
}

#[test]
fn restore_refuses_a_projected_view_of_a_missing_session() {
    let mut h = H::ready();
    let (_, sa) = h.client(1, "alice");
    let mut back = decoded(&h);
    back.projected_views.insert(SessionId(sa.0 ^ 1));
    assert!(matches!(
        Server::restore(
            back,
            h.server.node().config().clone(),
            h.server.config().clone()
        ),
        Err(RestoreError::ProjectedView { .. })
    ));
}

// ---- bulk loading (benchmarks) ----

#[test]
fn held_views_flush_once_when_released() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.server.hold_views(true);
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    assert!(!has(&h.take(a), "JOIN"), "held: nothing shown yet");
    assert!(!has(&h.take(b), "JOIN"), "held: nothing shown yet");
    let out = h.server.hold_views(false);
    h.absorb(out);
    let lines = h.take(a);
    assert!(has(&lines, "JOIN #c"), "{lines:?}");
    assert!(has(&lines, " 353 "), "names on release: {lines:?}");
    assert!(has(&h.take(b), "JOIN #c"));
}

// ---- IRCv3 caps from ircu2 ----

/// Register `nick` with `caps` (and `sasl`), logged in as `account` over SASL PLAIN.
fn logged_in_client(h: &mut H, id: u64, nick: &str, caps: &str, account: &str) -> ConnId {
    use base64::Engine as _;
    let c = h.open(id);
    let b64 = base64::engine::general_purpose::STANDARD.encode(format!("\0{account}\0pw"));
    h.send(
        c,
        &format!(
            "CAP LS 302\r\nCAP REQ :sasl {caps}\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE {b64}\r\n"
        ),
    );
    let (conn, attempt, _) = h.auth.pop().expect("auth request");
    h.input(ServerInput::AuthResult {
        conn,
        attempt,
        result: AuthResult::Success {
            account: account.into(),
            account_id: 0,
            account_flags: 0,
            oper: None,
        },
    });
    h.send(
        c,
        &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\nCAP END\r\n"),
    );
    let lines = h.take(c);
    assert!(has(&lines, " 001 "), "no welcome: {lines:?}");
    c
}

#[test]
fn echo_message_echoes_channel_and_private_messages_to_the_sender_only() {
    let mut h = H::ready();
    let (a, sa) = client_with_caps(&mut h, 1, "alice", "echo-message");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.take(b);
    h.send(a, "PRIVMSG #c :hi all\r\n");
    assert_eq!(
        h.take(a),
        vec![":alice!alice@192.0.2.1 PRIVMSG #c :hi all".to_string()]
    );
    assert_eq!(h.take(b).len(), 1);
    h.send(a, "NOTICE bob :psst\r\n");
    assert_eq!(
        h.take(a),
        vec![":alice!alice@192.0.2.1 NOTICE bob :psst".to_string()]
    );
    assert_eq!(h.take(b).len(), 1);
    // Without the cap: no echo.
    h.send(b, "PRIVMSG #c :hello\r\n");
    assert_eq!(h.take(b), Vec::<String>::new());
    assert_eq!(h.take(a).len(), 1);
}

#[test]
fn extended_join_and_account_tag_show_the_account() {
    let mut h = H::ready();
    let (b, sb) = client_with_caps(&mut h, 2, "bob", "extended-join account-tag");
    h.join(sb, "#c");
    h.take(b);
    let c = logged_in_client(&mut h, 3, "carol", "", "carolacct");
    h.send(c, "JOIN #c\r\n");
    assert_eq!(
        h.take(b),
        vec!["@account=carolacct :carol!carol@192.0.2.3 JOIN #c carolacct :Real carol".to_string()]
    );
    h.send(c, "PRIVMSG bob :hi\r\n");
    let got = h.take(b);
    assert_eq!(got.len(), 1);
    assert!(got[0].starts_with("@account=carolacct :carol!"), "{got:?}");
    // A client without either cap sees neither.
    let (d, sd) = h.client(4, "dave");
    h.join(sd, "#c");
    h.take(d);
    h.send(c, "PRIVMSG #c :all\r\n");
    assert_eq!(
        h.take(d),
        vec![":carol!carol@192.0.2.3 PRIVMSG #c :all".to_string()]
    );
}

#[test]
fn away_notify_tells_common_channels_but_not_the_user() {
    let mut h = H::ready();
    let (a, sa) = client_with_caps(&mut h, 1, "alice", "away-notify");
    let (b, sb) = client_with_caps(&mut h, 2, "bob", "away-notify");
    let (c, _) = client_with_caps(&mut h, 3, "carol", "away-notify");
    h.join(sa, "#c");
    h.join(sb, "#c");
    for conn in [a, b, c] {
        h.take(conn);
    }
    h.send(a, "AWAY :lunch\r\n");
    assert_eq!(codes(&h.take(a)), vec!["306"]);
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 AWAY :lunch".to_string()]
    );
    assert_eq!(h.take(c), Vec::<String>::new(), "no common channel");
    h.send(a, "AWAY\r\n");
    h.take(a);
    assert_eq!(h.take(b), vec![":alice!alice@192.0.2.1 AWAY".to_string()]);
    // An away user's JOIN is followed by its AWAY.
    h.send(a, "AWAY :brb\r\n");
    h.take(b);
    h.send(a, "JOIN #d\r\n");
    h.take(a);
    let (_, sc) = (c, h.server.session_of(c).expect("carol"));
    h.join(sc, "#d");
    h.take(c);
    h.send(a, "PART #d\r\nJOIN #d\r\n");
    assert_eq!(
        h.take(c),
        vec![
            ":alice!alice@192.0.2.1 PART #d".to_string(),
            ":alice!alice@192.0.2.1 JOIN #d".to_string(),
            ":alice!alice@192.0.2.1 AWAY :brb".to_string(),
        ]
    );
}

#[test]
fn invite_notify_tells_the_channels_operators() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (o, so) = client_with_caps(&mut h, 2, "oscar", "invite-notify");
    let (p, sp) = client_with_caps(&mut h, 3, "pete", "invite-notify");
    let (d, _) = h.client(4, "dave");
    h.join(sa, "#c");
    h.join(so, "#c");
    h.join(sp, "#c");
    h.send(a, "MODE #c +o oscar\r\n");
    for conn in [a, o, p, d] {
        h.take(conn);
    }
    h.send(a, "INVITE dave #c\r\n");
    assert_eq!(codes(&h.take(a)), vec!["341"]);
    assert_eq!(
        h.take(d),
        vec![":alice!alice@192.0.2.1 INVITE dave :#c".to_string()]
    );
    assert_eq!(
        h.take(o),
        vec![":alice!alice@192.0.2.1 INVITE dave #c".to_string()]
    );
    assert_eq!(h.take(p), Vec::<String>::new(), "not a channel operator");
}

#[test]
fn userhost_in_names_on_the_names_command() {
    let mut h = H::ready();
    let (a, sa) = client_with_caps(&mut h, 1, "alice", "userhost-in-names");
    let (_, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.send(a, "NAMES #c\r\n");
    let got = h.take(a);
    assert_eq!(
        got[0],
        ":hub1.testnet 353 alice = #c :bob!bob@192.0.2.2 @alice!alice@192.0.2.1"
    );
}

#[test]
fn clienttagdeny_star_denies_every_client_tag_unless_excepted() {
    use super::delivery::{CLIENTTAGDENY, client_tag_allowed};
    assert_eq!(CLIENTTAGDENY, "*", "IRCu's default, as 005 says");
    assert!(!client_tag_allowed("*", "+typing"));
    assert!(!client_tag_allowed("*", "+draft/react"));
    assert!(client_tag_allowed("*,-typing", "+typing"));
    assert!(!client_tag_allowed("*,-typing", "+draft/react"));
    assert!(client_tag_allowed("", "+typing"));
    assert!(!client_tag_allowed("typing", "+typing"));
    assert!(client_tag_allowed("typing", "+other"));
    assert!(
        !client_tag_allowed("", "label"),
        "only client-only tags relay"
    );
}

#[test]
fn caps_toggled_off_are_neither_offered_nor_accepted() {
    let mut cfg = ServerConfig::new(S, "testnet");
    cfg.caps.echo_message = false;
    cfg.caps.batch = false;
    let mut h = H::with_cfg(cfg);
    h.advance(300);
    let c = h.open(1);
    h.send(c, "CAP LS 302\r\n");
    let ls = h.take(c).join("\n");
    assert!(!ls.contains("echo-message"), "{ls}");
    assert!(!ls.contains("batch"), "{ls}");
    assert!(!ls.contains("labeled-response"), "needs batch: {ls}");
    assert!(ls.contains("away-notify"), "{ls}");
    h.send(c, "CAP REQ :echo-message\r\n");
    assert!(has(&h.take(c), " NAK "));
}

#[test]
fn resume_replay_is_batched_only_for_batch_clients() {
    // The batch itself is covered with the resume tests (`server/hydra/tests/resume.rs`); here: the open/close pair.
    let mut h = H::ready();
    let (a, _) = client_with_caps(&mut h, 1, "alice", "batch");
    h.server.resume_batch_open(a);
    h.server.resume_batch_pause(a);
    let out = h.server.take_out();
    h.absorb(out);
    let got = h.take(a);
    assert_eq!(got.len(), 1);
    assert!(got[0].starts_with(":hub1.testnet BATCH +"), "{got:?}");
    assert!(got[0].ends_with(" draft/resume-0.6"), "{got:?}");
    let (b, _) = h.client(2, "bob");
    h.server.resume_batch_open(b);
    let out = h.server.take_out();
    h.absorb(out);
    assert_eq!(h.take(b), Vec::<String>::new(), "no batch without the cap");
}

// ---- server notices ----

/// Make `conn` receive the server notices of `mask` (as `MODE <nick> +s <mask>` would for an operator).
fn listen(h: &mut H, conn: ConnId, mask: u32) {
    let c = h.server.conns.get_mut(&conn).expect("conn");
    c.modes.servnotice = true;
    c.modes.snomask = mask;
    h.server.listeners = None;
}

/// The texts of the server notices among `lines`.
fn notices(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| {
            l.split_once(" NOTICE * :*** Notice -- ")
                .map(|(_, t)| t.to_string())
        })
        .collect()
}

/// ircu2 `CLEARMODE`/`OPMODE` `HACK(4)` notices (`SNO_HACK4`): what the change clears or changes now, naming the
/// operator under `HIS_SNOTICES` (the default), else the hidden server under `HIS_MODEWHO`; six arguments a notice.
#[test]
fn clearmode_and_opmode_hack4_notices() {
    let mut h = H::ready();
    let (o, _) = h.client(1, "op");
    listen(&mut h, o, crate::snomask::SNO_HACK4);
    let (b, _) = h.client(2, "bob");
    h.send(b, "JOIN #c\r\nMODE #c +mik key\r\n");
    h.take(b);
    let ts = h.server.state().channels["#c"].created.wall_ms / 1000;
    let his = h.server.config().his.servername.clone();
    h.server.notice_clearmode("op", "#c", "ovpsmikbl");
    let out = h.server.take_out();
    h.absorb(out);
    assert_eq!(
        notices(&h.take(o)),
        [format!("HACK(4): op MODE #c -miko key bob [{ts}]")]
    );
    let bans: Vec<ModeChange> = (0..7)
        .map(|i| ModeChange::Ban {
            mask: format!("m{i}!*@*"),
            on: true,
        })
        .chain([
            ModeChange::Flag {
                flag: ChanFlag::Moderated,
                on: true,
            },
            ModeChange::Flag {
                flag: ChanFlag::Secret,
                on: true,
            },
        ])
        .collect();
    h.server.config_mut().his.snotices = false;
    h.server.notice_forced_modes("op", S, "#c", &bans);
    let out = h.server.take_out();
    h.absorb(out);
    let masks: Vec<String> = (0..6).map(|i| format!("m{i}!*@*")).collect();
    assert_eq!(
        notices(&h.take(o)),
        [
            format!("HACK(4): {his} MODE #c +sbbbbbb {} [{ts}]", masks.join(" ")),
            format!("HACK(4): {his} MODE #c +b m6!*@* [{ts}]"),
        ]
    );
    // ircu2's mode buffer order (`channel.c` `modebuf_flush_int`): the flags in its table's order, then the key and
    // limit, bans and members as `mode_parse` queues them.
    let changes = [
        ModeChange::Voice {
            target: h.server.session_of(b).expect("bob"),
            on: true,
        },
        ModeChange::Flag {
            flag: ChanFlag::InviteOnly,
            on: false,
        },
        ModeChange::Key(None),
        ModeChange::Flag {
            flag: ChanFlag::Secret,
            on: true,
        },
        ModeChange::Flag {
            flag: ChanFlag::Private,
            on: false,
        },
        ModeChange::Limit(Some(5)),
    ];
    h.server.notice_forced_modes("op", S, "#c", &changes);
    let out = h.server.take_out();
    h.absorb(out);
    assert_eq!(
        notices(&h.take(o)),
        [format!("HACK(4): {his} MODE #c -ik+slv key 5 bob [{ts}]")]
    );
}

/// ircu2 `do_clearmode` removes the bans from the head of the list: the `HACK(4)` notice names them newest first.
#[test]
fn clearmode_notice_names_bans_newest_first() {
    let mut h = H::ready();
    let (o, _) = h.client(1, "op");
    listen(&mut h, o, crate::snomask::SNO_HACK4);
    let (b, _) = h.client(2, "bob");
    h.send(b, "JOIN #c\r\n");
    for mask in ["first!*@*", "second!*@*", "a!*@*"] {
        h.send(b, &format!("MODE #c +b {mask}\r\n"));
    }
    h.take(b);
    let ts = h.server.state().channels["#c"].created.wall_ms / 1000;
    h.server.notice_clearmode("op", "#c", "b");
    let out = h.server.take_out();
    h.absorb(out);
    assert_eq!(
        notices(&h.take(o)),
        [format!(
            "HACK(4): op MODE #c -bbb a!*@* second!*@* first!*@* [{ts}]"
        )]
    );
}

/// IRCu `register_user`: `{<class>}` is the connection class the client was admitted to.
#[test]
fn client_connecting_names_the_connection_class() {
    use crate::config::{ClientBlock, ConnClass};
    let mut cfg = ServerConfig::new(S, "testnet");
    cfg.connexit_notices = true;
    cfg.classes = vec![ConnClass {
        name: "users".into(),
        sendq: 100_000,
        maxflood: 8_192,
        pingfreq_secs: 90,
        maxlinks: 0,
    }];
    let block = |ip: &str, class: Option<&str>| ClientBlock {
        class: class.map(str::to_string),
        username: None,
        host: None,
        ip: Some(ip.into()),
        password_hash: None,
        maxlinks: 10,
        port: 0,
    };
    cfg.clients = vec![
        block("192.0.2.2/32", Some("users")),
        block("0.0.0.0/0", None),
    ];
    let mut h = H::with_cfg(cfg);
    h.advance(300);
    let (o, _) = h.client(1, "op");
    listen(&mut h, o, crate::snomask::SNO_CONNEXIT);
    h.client(2, "bob");
    h.client(3, "carol");
    let got = notices(&h.take(o));
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(
        got[0]
            .starts_with("Client connecting: bob (bob@192.0.2.2) [192.0.2.2] {users} [Real bob] <"),
        "{got:?}"
    );
    assert!(got[1].contains(" {default} "), "{got:?}");
}
