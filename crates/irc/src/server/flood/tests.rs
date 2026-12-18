//! Target-change (`439`) and nick-change (`438`) throttling on a `Server` around a real single-member `Node`, driven
//! over client bytes with a fake clock.

use std::collections::BTreeMap;

use ircu3_core::ids::{Incarnation, ServerId, SessionId, Time};
use ircu3_node::config::{Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{InjectOp, Input, Output, RequestId};

use crate::config::ServerConfig;
use crate::server::{ConnId, PeerInfo, Server, ServerInput, ServerOutput, ServerTimer};

const S: &str = "hub1.testnet";
const T0: u64 = 1_767_225_600_000;
const MS: u64 = 1_000_000;
const SEC: u64 = 1_000;

fn t(ms: u64) -> Time {
    Time {
        wall_ms: T0 + ms,
        mono_ns: ms * MS,
    }
}

fn node_cfg() -> NodeConfig {
    let network = NetworkConfig {
        name: "testnet".into(),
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

pub(crate) struct H {
    pub(crate) server: Server,
    pub(crate) now_ms: u64,
    timers: BTreeMap<ServerTimer, u64>,
    rx: BTreeMap<ConnId, Vec<u8>>,
    pub(crate) closed: BTreeMap<ConnId, String>,
    /// The read gate of every connection the server paused or resumed (`true`: paused).
    pub(crate) gates: BTreeMap<ConnId, bool>,
    next_host_request: u64,
}

impl H {
    /// Ready with the default rules active, at 1000 s on the monotonic clock.
    pub(crate) fn ready(cfg: ServerConfig) -> H {
        let (server, out) = Server::new(node_cfg(), cfg, Incarnation(7), t(0));
        let mut h = H {
            server,
            now_ms: 0,
            timers: BTreeMap::new(),
            rx: BTreeMap::new(),
            closed: BTreeMap::new(),
            gates: BTreeMap::new(),
            next_host_request: 0,
        };
        h.absorb(out);
        h.advance(1_000 * SEC);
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
                ServerOutput::SetSweep { at_mono_ns } => {
                    self.timers.insert(ServerTimer::Sweep, at_mono_ns);
                }
                ServerOutput::ClientSend { conn, data, .. } => {
                    assert!(!self.closed.contains_key(&conn), "send after close");
                    self.rx.entry(conn).or_default().extend(data);
                }
                ServerOutput::ClientReadGate { conn, paused } => {
                    self.gates.insert(conn, paused);
                }
                ServerOutput::ClientClose { conn, error } => {
                    self.closed.insert(conn, error);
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

    pub(crate) fn open(&mut self, id: u64, ip: &str) -> ConnId {
        let conn = ConnId(id);
        self.input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: ip.to_string(),
                tls: false,
                cert_sha256: None,
                ..PeerInfo::default()
            },
        });
        conn
    }

    pub(crate) fn bytes(&mut self, conn: ConnId, data: &[u8]) {
        self.input(ServerInput::ClientBytes {
            conn,
            data: data.to_vec(),
        });
    }

    pub(crate) fn send(&mut self, conn: ConnId, text: &str) {
        self.bytes(conn, format!("{text}\r\n").as_bytes());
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

    /// Open (from `192.0.2.<id>`) and register `nick`; the welcome burst is consumed.
    pub(crate) fn client(&mut self, id: u64, nick: &str) -> (ConnId, SessionId) {
        let conn = self.open(id, &format!("192.0.2.{id}"));
        self.send(conn, &format!("NICK {nick}"));
        self.send(conn, &format!("USER {nick} 0 * :Real {nick}"));
        let lines = self.take(conn);
        assert!(has(&lines, " 001 "), "no welcome: {lines:?}");
        (conn, self.server.session_of(conn).expect("registered"))
    }

    fn host_inject(&mut self, op: InjectOp) {
        self.next_host_request += 1;
        let request = RequestId(self.next_host_request);
        self.input(ServerInput::Node(Input::Inject { request, op }));
    }

    /// Register a user with no local connection.
    fn remote_user(&mut self, session: SessionId, nick: &str) {
        self.host_inject(InjectOp::Register {
            session,
            nick: nick.into(),
            ident: "~r".into(),
            host: "remote.example".into(),
            realname: "R".into(),
            account: None,
            invisible: false,
        });
    }

    fn join(&mut self, session: SessionId, channel: &str) {
        self.host_inject(InjectOp::Join {
            session,
            channel: channel.into(),
            key: None,
        });
    }

    fn members(&self, channel: &str) -> usize {
        self.server
            .state()
            .channels
            .get(channel)
            .map_or(0, |c| c.members.len())
    }
}

/// Let `secs` seconds pass, the clients in `conns` answering pings.
pub(crate) fn idle(h: &mut H, secs: u64, conns: &[ConnId]) {
    let end = h.now_ms + secs * SEC;
    while h.now_ms < end {
        h.advance((h.now_ms + 60 * SEC).min(end));
        for &c in conns {
            h.send(c, "PONG :x");
        }
    }
}

/// IRCu's defaults without the input lag: these tests send many lines at one instant.
fn unthrottled() -> ServerConfig {
    crate::config::unthrottled(ServerConfig::new(S, "testnet"))
}

pub(crate) fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

/// Ten remote users `u0`..`u9` plus `u10` and `u11`.
fn remote_users(h: &mut H) {
    for n in 0..12u128 {
        h.remote_user(SessionId(1_000 + n), &format!("u{n}"));
    }
}

// ---- target changes (439) ----

#[test]
fn messages_to_an_eleventh_new_user_get_439_then_silence() {
    let mut h = H::ready(unthrottled());
    remote_users(&mut h);
    let (a, _) = h.client(1, "alice");
    for n in 0..10 {
        h.send(a, &format!("PRIVMSG u{n} :hi"));
    }
    assert_eq!(h.take(a), Vec::<String>::new());
    h.send(a, "PRIVMSG U10 :hi");
    assert_eq!(
        h.take(a),
        vec![format!(
            ":{S} 439 alice u10 :Target change too fast. Please wait 130 seconds."
        )]
    );
    // Known targets cost nothing.
    h.send(a, "PRIVMSG u3 :again");
    assert_eq!(h.take(a), Vec::<String>::new());
    // NOTICE and TAGMSG count too; every refusal adds two seconds.
    h.send(a, "NOTICE u11 :x");
    assert!(has(&h.take(a), " 439 alice u11 :"));
    // Once a free target is regained the message goes out.
    h.advance(h.now_ms + 140 * SEC);
    h.take(a);
    h.send(a, "PRIVMSG u10 :hi");
    assert_eq!(h.take(a), Vec::<String>::new());
    h.send(a, "PRIVMSG u11 :hi");
    assert!(has(&h.take(a), " 439 alice u11 :"));
}

#[test]
fn deep_in_debt_refusals_are_silent() {
    let mut h = H::ready(unthrottled());
    remote_users(&mut h);
    let (a, _) = h.client(1, "alice");
    for n in 0..10 {
        h.send(a, &format!("PRIVMSG u{n} :hi"));
    }
    // 130, 132, ... 136: replies while under TARGET_DELAY + 8 = 136 seconds of debt, then silence.
    let mut replies = 0;
    for _ in 0..10 {
        h.send(a, "PRIVMSG u10 :hi");
        replies += h.take(a).len();
    }
    assert_eq!(replies, 4);
}

#[test]
fn a_sender_can_be_answered_without_a_free_target() {
    let mut h = H::ready(unthrottled());
    remote_users(&mut h);
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    for n in 0..10 {
        h.send(a, &format!("PRIVMSG u{n} :hi"));
    }
    h.send(b, "PRIVMSG alice :hello");
    assert!(has(&h.take(a), "PRIVMSG alice :hello"));
    h.send(a, "PRIVMSG bob :hi back");
    assert_eq!(h.take(a), Vec::<String>::new());
    assert!(has(&h.take(b), "PRIVMSG bob :hi back"));
}

#[test]
fn channel_messages_count_only_on_no_external_channels() {
    let mut h = H::ready(unthrottled());
    let (a, sa) = h.client(1, "alice");
    // Twelve channels joined from the host (no target spent), alice is op in each: +n is the default for a new
    // channel only through MODE, so set it on the first eleven.
    for n in 0..12 {
        h.join(sa, &format!("#c{n}"));
    }
    h.take(a);
    for n in 0..11 {
        h.send(a, &format!("MODE #c{n} +n"));
    }
    h.send(a, "MODE #c11 -n");
    h.take(a);
    for n in 0..10 {
        h.send(a, &format!("PRIVMSG #c{n} :x"));
    }
    assert_eq!(h.take(a), Vec::<String>::new());
    h.send(a, "PRIVMSG #C10 :x");
    assert!(has(&h.take(a), &format!(":{S} 439 alice #c10 :")));
    // Without +n a channel is no target.
    h.send(a, "PRIVMSG #c11 :x");
    assert_eq!(h.take(a), Vec::<String>::new());
}

#[test]
fn invite_counts_as_a_target() {
    let mut h = H::ready(unthrottled());
    remote_users(&mut h);
    let (a, sa) = h.client(1, "alice");
    h.join(sa, "#c");
    for n in 0..10 {
        h.send(a, &format!("PRIVMSG u{n} :hi"));
    }
    h.take(a);
    h.send(a, "INVITE u10 #c");
    let lines = h.take(a);
    assert!(has(&lines, " 439 alice u10 :"), "{lines:?}");
    assert!(!has(&lines, " 341 "), "{lines:?}");
    assert!(
        !h.server.state().channels["#c"]
            .invites
            .contains(&SessionId(1_010))
    );
}

#[test]
fn joins_without_a_free_target_go_ahead_as_delayed_targets() {
    let mut h = H::ready(unthrottled());
    let (a, _) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    remote_users(&mut h);
    for n in 0..10 {
        h.send(a, &format!("PRIVMSG u{n} :hi"));
    }
    h.take(a);
    h.join(sb, "#late");
    h.take(b);
    // ircu2 `check_target_join` with `JOIN_TARGET` off (`check_target_limit_quiet`): no `439` and no penalty.
    h.send(a, "JOIN #late");
    let lines = h.take(a);
    assert!(!has(&lines, " 439 "), "{lines:?}");
    assert!(has(&lines, " JOIN #late"), "{lines:?}");
    assert_eq!(h.members("#late"), 2, "joined anyway");
    h.send(a, "PRIVMSG u10 :hi");
    assert_eq!(
        h.take(a),
        vec![format!(
            ":{S} 439 alice u10 :Target change too fast. Please wait 130 seconds."
        )],
        "the join added no two seconds"
    );
    // A part of a delayed target with no free target loses its reason.
    h.take(b);
    h.send(a, "PART #late :bye now");
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 PART #late".to_string()]
    );
}

#[test]
fn a_message_pays_for_a_delayed_target() {
    let mut h = H::ready(unthrottled());
    let (a, _) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    remote_users(&mut h);
    for n in 0..10 {
        h.send(a, &format!("PRIVMSG u{n} :hi"));
    }
    h.join(sb, "#late");
    h.send(a, "JOIN #late");
    h.take(a);
    h.take(b);
    h.send(b, "MODE #late -n");
    h.take(a);
    h.take(b);
    // #late is not +n: the message costs no target and clears the delayed target.
    h.send(a, "PRIVMSG #late :hello");
    h.take(b);
    h.send(a, "PART #late :bye now");
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 PART #late :bye now".to_string()]
    );
}

#[test]
fn quit_drops_its_message_while_delayed_targets_are_unpaid() {
    let mut h = H::ready(unthrottled());
    let (a, _) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    remote_users(&mut h);
    for n in 0..10 {
        h.send(a, &format!("PRIVMSG u{n} :hi"));
    }
    h.join(sb, "#late");
    h.send(a, "JOIN #late");
    h.take(b);
    h.send(a, "QUIT :see you");
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 QUIT :Quit".to_string()]
    );
}

#[test]
fn quit_keeps_its_message_once_targets_are_free_again() {
    let mut h = H::ready(unthrottled());
    let (a, _) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    remote_users(&mut h);
    for n in 0..10 {
        h.send(a, &format!("PRIVMSG u{n} :hi"));
    }
    h.join(sb, "#late");
    h.send(a, "JOIN #late");
    idle(&mut h, 300, &[a, b]);
    h.take(b);
    h.send(a, "QUIT :see you");
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 QUIT :Quit: see you".to_string()]
    );
}

// ---- nick changes (438) ----

#[test]
fn a_third_quick_nick_change_is_438_and_bounced() {
    let mut h = H::ready(unthrottled());
    let (a, sa) = h.client(1, "alice");
    h.send(a, "NICK alice2");
    h.send(a, "NICK alice3");
    h.take(a);
    h.send(a, "NICK alice4");
    assert_eq!(
        h.take(a),
        vec![
            format!(":{S} 438 alice3 alice4 :Nick change too fast. Please wait 32 seconds."),
            ":alice3!alice@192.0.2.1 NICK alice3".to_string(),
        ]
    );
    assert_eq!(h.server.state().users[&sa].nick, "alice3");
    idle(&mut h, 32, &[a]);
    h.take(a);
    h.send(a, "NICK alice4");
    assert_eq!(h.server.state().users[&sa].nick, "alice4");
}

#[test]
fn rejected_nick_changes_spend_no_nick_delay() {
    let mut h = H::ready(unthrottled());
    let (a, _) = h.client(1, "alice");
    let _ = h.client(2, "bob");
    for _ in 0..5 {
        h.send(a, "NICK bob");
        assert!(has(&h.take(a), " 433 "));
    }
    h.send(a, "NICK alice2");
    h.send(a, "NICK alice3");
    assert!(!has(&h.take(a), " 438 "));
}

// ---- receive queue and input lag (IRCu defaults) ----

/// `[flood] overflow = "kill"`: IRCu's behaviour.
fn ircu_kill() -> ServerConfig {
    let mut cfg = ServerConfig::new(S, "testnet");
    cfg.flood.overflow = crate::config::FloodOverflow::Kill;
    cfg
}

#[test]
fn a_flood_of_lines_is_excess_flood_and_quits_with_that_reason() {
    let mut h = H::ready(ircu_kill());
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    idle(&mut h, 20, &[]);
    h.take(a);
    h.take(b);
    let paste: String = (0..80)
        .map(|i| format!("PRIVMSG #c :line {i}\r\n"))
        .collect();
    h.bytes(a, paste.as_bytes());
    assert_eq!(
        h.take(a),
        vec!["ERROR :Closing Link: alice by hub1.testnet (Excess Flood)".to_string()]
    );
    assert_eq!(h.closed.get(&a).map(String::as_str), Some("Excess Flood"));
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 QUIT :Excess Flood".to_string()]
    );
}

#[test]
fn an_unregistered_flood_is_excess_flood_too() {
    let mut h = H::ready(ircu_kill());
    let c = h.open(1, "192.0.2.1");
    h.bytes(c, "x".repeat(2_000).as_bytes());
    assert_eq!(
        h.take(c),
        vec!["ERROR :Closing Link:  by hub1.testnet (Excess Flood)".to_string()]
    );
    assert!(h.closed.contains_key(&c));
}

// ---- the throttle (ircu3's default instead of IRCu's kill) ----

/// 80 short lines: about 1.4 KB, over `CLIENT_FLOOD`.
fn paste(tag: &str) -> String {
    (0..80)
        .map(|i| format!("PRIVMSG #c :{tag} {i}\r\n"))
        .collect()
}

/// Open from `ip` and register `nick`.
fn client_from(h: &mut H, id: u64, ip: &str, nick: &str) -> (ConnId, SessionId) {
    let conn = h.open(id, ip);
    h.send(conn, &format!("NICK {nick}"));
    h.send(conn, &format!("USER {nick} 0 * :Real {nick}"));
    let lines = h.take(conn);
    assert!(has(&lines, " 001 "), "no welcome: {lines:?}");
    (conn, h.server.session_of(conn).expect("registered"))
}

fn privmsgs(lines: &[String]) -> usize {
    lines.iter().filter(|l| l.contains(" PRIVMSG ")).count()
}

#[test]
fn a_flood_is_throttled_not_killed_and_reading_resumes_once_half_drained() {
    let mut cfg = ServerConfig::new(S, "testnet");
    // A larger limit, so the queue takes longer to drain than the ping timeout (2 x 90 s).
    cfg.flood.client_flood = 4096;
    cfg.flood.throttle_max_secs = 1_000;
    let mut h = H::ready(cfg);
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    idle(&mut h, 20, &[]);
    h.take(a);
    h.take(b);
    let paste: String = (0..250)
        .map(|i| format!("PRIVMSG #c :line {i}\r\n"))
        .collect();
    assert!(paste.len() > 4096);
    h.bytes(a, paste.as_bytes());
    assert_eq!(h.gates.get(&a), Some(&true), "reading paused");
    assert!(!h.closed.contains_key(&a));
    assert!(h.server.read_paused(a));
    // The input lag still meters the lines out: a burst of five, then one per two seconds.
    assert_eq!(privmsgs(&h.take(b)), 5);
    let mut seen = 5;
    let mut resumed_at = None;
    for s in 1..=700 {
        h.advance(h.now_ms + SEC);
        seen += privmsgs(&h.take(b));
        if s % 30 == 0 {
            // bob stays alive, and so does alice once she may send again.
            h.send(b, "PONG :hub1.testnet");
            if resumed_at.is_some() {
                h.send(a, "PONG :hub1.testnet");
            }
        }
        let to_a = h.take(a);
        if resumed_at.is_none() {
            // Paused past the ping timeout: no ping timeout, and no keepalive PING either.
            assert!(!has(&to_a, "PING"), "{s}: {to_a:?}");
            if h.gates.get(&a) == Some(&false) {
                resumed_at = Some(s);
                // Half the limit drained.
                let queued = h.server.client(a).expect("open").queued_bytes();
                assert!(queued <= 2048 && queued > 2000, "{queued}");
            }
        }
    }
    let resumed_at = resumed_at.expect("reading resumed");
    assert!(resumed_at > 180, "{resumed_at}");
    assert_eq!(seen, 250, "every line ran");
    assert!(!h.closed.contains_key(&a));
    assert!(!h.server.read_paused(a));
}

#[test]
fn a_third_throttled_connection_from_one_address_is_excess_flood() {
    let mut h = H::ready(ServerConfig::new(S, "testnet"));
    let ip = "192.0.2.9";
    let (c1, _) = client_from(&mut h, 1, ip, "a1");
    let (c2, _) = client_from(&mut h, 2, ip, "a2");
    let (c3, _) = client_from(&mut h, 3, ip, "a3");
    // Another address is counted on its own.
    let (other, _) = client_from(&mut h, 4, "2001:db8::1", "v6");
    let (same64, _) = client_from(&mut h, 5, "2001:db8::2", "v6b");
    for c in [c1, c2, other, same64] {
        h.bytes(c, paste("x").as_bytes());
        assert_eq!(h.gates.get(&c), Some(&true), "{c:?}");
        assert!(!h.closed.contains_key(&c));
    }
    h.bytes(c3, paste("x").as_bytes());
    assert_eq!(h.closed.get(&c3).map(String::as_str), Some("Excess Flood"));
    assert_eq!(h.gates.get(&c3), None, "never paused");
    // A third in the same IPv6 /64 is one too many as well.
    let (third64, _) = client_from(&mut h, 6, "2001:db8::3", "v6c");
    h.bytes(third64, paste("x").as_bytes());
    assert_eq!(
        h.closed.get(&third64).map(String::as_str),
        Some("Excess Flood")
    );
}

#[test]
fn throttled_connections_are_capped_by_percent_of_max_clients() {
    let mut cfg = ServerConfig::new(S, "testnet");
    // 5 % of 20: one throttled connection at once.
    cfg.flood.max_clients = 20;
    let mut h = H::ready(cfg);
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    h.bytes(a, paste("x").as_bytes());
    assert_eq!(h.gates.get(&a), Some(&true));
    h.bytes(b, paste("x").as_bytes());
    assert_eq!(h.closed.get(&b).map(String::as_str), Some("Excess Flood"));
    assert!(!h.closed.contains_key(&a));
}

#[test]
fn a_throttle_longer_than_throttle_max_secs_is_excess_flood() {
    let mut cfg = ServerConfig::new(S, "testnet");
    cfg.flood.throttle_max_secs = 5;
    let mut h = H::ready(cfg);
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    idle(&mut h, 20, &[]);
    h.take(b);
    h.bytes(a, paste("x").as_bytes());
    assert_eq!(h.gates.get(&a), Some(&true));
    h.advance(h.now_ms + 4 * SEC);
    assert!(!h.closed.contains_key(&a));
    h.advance(h.now_ms + 2 * SEC);
    assert_eq!(h.closed.get(&a).map(String::as_str), Some("Excess Flood"));
    assert!(has(&h.take(b), ":alice!alice@192.0.2.1 QUIT :Excess Flood"));
}

/// IRCu `dead_link` (`send.c` 241-246): a client the host dropped for its SendQ quits `Max sendQ exceeded`.
#[test]
fn a_sendq_overflow_quits_with_ircus_reason() {
    let mut h = H::ready(ServerConfig::new(S, "testnet"));
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    idle(&mut h, 20, &[]);
    h.take(b);
    h.input(ServerInput::ClientSendqExceeded { conn: a });
    assert!(h.server.client(a).is_none());
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 QUIT :Max sendQ exceeded".to_string()]
    );
}

#[test]
fn ircu_kill_mode_never_pauses() {
    let mut h = H::ready(ircu_kill());
    let (a, _) = h.client(1, "alice");
    h.bytes(a, paste("x").as_bytes());
    assert_eq!(h.closed.get(&a).map(String::as_str), Some("Excess Flood"));
    assert!(h.gates.is_empty());
}

// ---- connection classes (IRCu `Class` blocks) ----

fn classes_cfg() -> ServerConfig {
    use crate::config::{ClientBlock, ConnClass};
    let mut cfg = ServerConfig::new(S, "testnet");
    cfg.classes = vec![ConnClass {
        name: "bots".into(),
        sendq: 4_000,
        maxflood: 8_192,
        pingfreq_secs: 30,
        maxlinks: 1,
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
        block("192.0.2.128/25", Some("bots")),
        block("0.0.0.0/0", None),
    ];
    cfg
}

#[test]
fn a_client_block_puts_its_clients_in_its_class_with_its_sendq() {
    let mut h = H::ready(classes_cfg());
    let bot = h.open(1, "192.0.2.200");
    assert_eq!(
        h.server.client_sendq(bot),
        512 << 10,
        "the default before admission"
    );
    h.send(bot, "NICK bot\r\nUSER bot 0 * :Bot");
    assert!(has(&h.take(bot), " 001 "));
    assert_eq!(h.server.client_sendq(bot), 4_000);
    let (user, _) = client_from(&mut h, 2, "192.0.2.1", "user");
    assert_eq!(h.server.client_sendq(user), 512 << 10);
}

#[test]
fn a_full_class_refuses_with_ircus_reason() {
    let mut h = H::ready(classes_cfg());
    let (_bot, _) = client_from(&mut h, 1, "192.0.2.200", "bot1");
    let second = h.open(2, "192.0.2.201");
    h.send(second, "NICK bot2\r\nUSER bot2 0 * :Bot");
    assert_eq!(
        h.take(second),
        vec![
            "ERROR :Closing Link: bot2 by hub1.testnet (Sorry, your connection class is full - try again later \
             or try another server)"
                .to_string()
        ]
    );
    assert!(h.closed.contains_key(&second));
    // The default class has no limit.
    client_from(&mut h, 3, "192.0.2.3", "u3");
    client_from(&mut h, 4, "192.0.2.4", "u4");
}

/// IRCu `ExemptThrottle`: a class whose `maxflood` exceeds `CLIENT_FLOOD` has no input lag.
#[test]
fn a_class_above_client_flood_has_no_input_lag() {
    let mut h = H::ready(classes_cfg());
    let (bot, sbot) = client_from(&mut h, 1, "192.0.2.200", "bot");
    let (u, su) = client_from(&mut h, 2, "192.0.2.2", "user");
    h.join(sbot, "#c");
    h.join(su, "#c");
    idle(&mut h, 20, &[]);
    h.take(u);
    h.bytes(bot, paste("fast").as_bytes());
    assert_eq!(privmsgs(&h.take(u)), 80, "every line at once");
    assert!(h.gates.is_empty(), "1.4 KB is under its maxflood");
    // The default class's limit and lag still apply to the other client.
    h.take(bot);
    h.bytes(u, paste("slow").as_bytes());
    assert_eq!(h.gates.get(&u), Some(&true));
    assert_eq!(privmsgs(&h.take(bot)), 5);
}

#[test]
fn lagging_lines_are_processed_by_the_sweep() {
    let mut h = H::ready(ServerConfig::new(S, "testnet"));
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    idle(&mut h, 20, &[]);
    h.take(a);
    h.take(b);
    let burst: String = (0..8).map(|i| format!("PRIVMSG #c :m{i}\r\n")).collect();
    h.bytes(a, burst.as_bytes());
    let first: Vec<String> = h.take(b);
    assert_eq!(first.len(), 5, "a burst of five: {first:?}");
    // The other three follow one per two seconds, from the sweep.
    h.advance(h.now_ms + SEC);
    assert_eq!(h.take(b).len(), 1);
    h.advance(h.now_ms + 2 * SEC);
    assert_eq!(h.take(b).len(), 1);
    h.advance(h.now_ms + 2 * SEC);
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 PRIVMSG #c :m7".to_string()]
    );
}

/// A deviation from IRCu: a line that makes several state changes is charged
/// half a second of input lag for each after the first, rounded up, besides the line's own.
#[test]
fn every_state_change_of_a_line_after_the_first_adds_lag() {
    let mut h = H::ready(ServerConfig::new(S, "testnet"));
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    idle(&mut h, 20, &[]);
    h.take(a);
    h.take(b);
    // Nine joins: 2 s for the line, 4 s for the eight further joins.
    h.send(a, "JOIN #c1,#c2,#c3,#c4,#c5,#c6,#c7,#c8,#c9");
    assert_eq!(h.members("#c9"), 1, "joined");
    let burst: String = (0..5).map(|i| format!("PRIVMSG bob :m{i}\r\n")).collect();
    h.bytes(a, burst.as_bytes());
    assert_eq!(
        h.take(b).len(),
        2,
        "6 s of lag left room for two more lines, not four"
    );
    // A line with one state change costs what IRCu charges.
    let (c, _) = h.client(3, "carol");
    idle(&mut h, 20, &[]);
    h.take(b);
    h.send(c, "JOIN #d");
    h.bytes(c, burst.as_bytes());
    assert_eq!(h.take(b).len(), 4);
}

// ---- ircu3's message rate limit (an extra) ----

#[test]
fn the_message_rate_limit_is_off_by_default() {
    let mut h = H::ready(unthrottled());
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.take(b);
    // Over the default burst of 20, all at one instant: none dropped.
    for i in 0..40 {
        h.send(a, &format!("PRIVMSG #c :{i}"));
    }
    assert_eq!(h.take(b).len(), 40);
    assert_eq!(h.take(a), Vec::<String>::new());
    assert_eq!(h.server.counters().rate_limited, 0);
}

#[test]
fn the_message_rate_limit_drops_with_a_notice_when_enabled() {
    let mut cfg = unthrottled();
    cfg.msg_rate_limit = true;
    cfg.msg_burst = 3;
    let mut h = H::ready(cfg);
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.take(b);
    for i in 0..5 {
        h.send(a, &format!("PRIVMSG #c :{i}"));
    }
    assert_eq!(h.take(b).len(), 3);
    assert_eq!(h.take(a).len(), 2);
    assert_eq!(h.server.counters().rate_limited, 2);
}

// ---- IP registry (IPcheck) ----

/// Opens `id` from `ip` and registers `nick`; every line received.
fn register_from(h: &mut H, id: u64, ip: &str, nick: &str) -> Vec<String> {
    let c = h.open(id, ip);
    h.send(c, &format!("NICK {nick}"));
    h.send(c, &format!("USER {nick} 0 * :Real {nick}"));
    h.take(c)
}

#[test]
fn a_fourth_quick_connect_from_one_address_is_throttled() {
    // H::ready starts the server 1000 s ago: past IPCHECK_CLONE_DELAY.
    let mut h = H::ready(unthrottled());
    for id in 1..=3 {
        h.open(id, "198.51.100.7");
        h.now_ms += SEC;
    }
    let c = h.open(4, "198.51.100.7");
    assert_eq!(
        h.take(c),
        vec!["ERROR :Your host is trying to (re)connect too fast -- throttled".to_string()]
    );
    assert_eq!(
        h.closed.get(&c).map(String::as_str),
        Some("Your host is trying to (re)connect too fast -- throttled")
    );
    assert!(h.server.client(c).is_none(), "never a client");
    assert_eq!(h.server.counters().throttled, 1);
    // Another address is not affected.
    let lines = register_from(&mut h, 5, "198.51.100.8", "other");
    assert!(has(&lines, " 001 other "), "{lines:?}");
}

#[test]
fn nothing_is_throttled_right_after_start() {
    let (server, _) = Server::new(node_cfg(), unthrottled(), Incarnation(7), t(0));
    let mut h = H {
        server,
        now_ms: 0,
        timers: BTreeMap::new(),
        rx: BTreeMap::new(),
        closed: BTreeMap::new(),
        gates: BTreeMap::new(),
        next_host_request: 0,
    };
    for id in 1..=10 {
        h.open(id, "198.51.100.7");
    }
    assert!(h.closed.is_empty());
    assert_eq!(h.server.counters().throttled, 0);
}

#[test]
fn registration_ends_with_the_ipcheck_notice() {
    let mut h = H::ready(unthrottled());
    let lines = register_from(&mut h, 1, "198.51.100.7", "alice");
    assert_eq!(
        lines.last().map(String::as_str),
        Some(":hub1.testnet NOTICE alice :on 1 ca 1(4) ft 10(10)")
    );
    let lines = register_from(&mut h, 2, "198.51.100.7", "bob");
    assert_eq!(
        lines.last().map(String::as_str),
        Some(":hub1.testnet NOTICE bob :on 2 ca 2(4) ft 10(10)")
    );
}

#[test]
fn free_targets_and_recent_targets_carry_over_a_reconnect() {
    let mut h = H::ready(unthrottled());
    remote_users(&mut h);
    register_from(&mut h, 1, "198.51.100.7", "alice");
    let a = ConnId(1);
    for n in 0..10 {
        h.send(a, &format!("PRIVMSG u{n} :hi"));
    }
    h.send(a, "QUIT :brb");
    assert!(h.closed.contains_key(&a));
    h.now_ms += SEC;
    // The next client from that address starts without free targets but knows alice's.
    let lines = register_from(&mut h, 2, "198.51.100.7", "alice");
    assert_eq!(
        lines.last().map(String::as_str),
        Some(":hub1.testnet NOTICE alice :on 1 ca 2(4) ft 0(10) tr")
    );
    let c = ConnId(2);
    h.send(c, "PRIVMSG u3 :back");
    assert_eq!(h.take(c), Vec::<String>::new());
    h.send(c, "PRIVMSG u10 :hi");
    assert_eq!(
        h.take(c),
        vec![format!(
            ":{S} 439 alice u10 :Target change too fast. Please wait 3 seconds."
        )]
    );
    // A different address starts fresh.
    let lines = register_from(&mut h, 3, "198.51.100.8", "carol");
    assert!(has(&lines, " ft 10(10)"), "{lines:?}");
}

// ---- IPcheck at accept ----

#[test]
fn admission_at_accept_counts_once_and_refuses_the_fourth_quick_connect() {
    let mut h = H::ready(unthrottled());
    let ip: std::net::IpAddr = "198.51.100.7".parse().expect("ip");
    for id in 1..=3 {
        h.input(ServerInput::ClientAdmit {
            conn: ConnId(id),
            ip,
        });
        assert!(h.server.is_admitted(ConnId(id)), "{id} admitted");
        h.now_ms += SEC;
    }
    h.input(ServerInput::ClientAdmit {
        conn: ConnId(4),
        ip,
    });
    assert!(!h.server.is_admitted(ConnId(4)), "the fourth is throttled");
    assert_eq!(h.server.counters().throttled, 1);
    assert!(h.take(ConnId(4)).is_empty(), "the host writes the refusal");
    // The admitted connection opens without a second registry count: `on 3`, not `on 4` (the refused attempt
    // counts in `ca`, as in IRCu).
    h.open(1, "198.51.100.7");
    assert!(!h.server.is_admitted(ConnId(1)), "the admission was used");
    h.send(ConnId(1), "NICK alice");
    h.send(ConnId(1), "USER alice 0 * :Real alice");
    let lines = h.take(ConnId(1));
    assert_eq!(
        lines.last().map(String::as_str),
        Some(":hub1.testnet NOTICE alice :on 3 ca 4(4) ft 10(10)"),
        "{lines:?}"
    );
}

#[test]
fn an_abandoned_admission_leaves_the_registry() {
    let mut h = H::ready(unthrottled());
    let ip: std::net::IpAddr = "198.51.100.7".parse().expect("ip");
    h.input(ServerInput::ClientAdmit {
        conn: ConnId(1),
        ip,
    });
    assert_eq!(h.server.ipcheck_connected(ip), 1);
    h.input(ServerInput::ClientAbandoned { conn: ConnId(1) });
    assert!(!h.server.is_admitted(ConnId(1)));
    assert_eq!(
        h.server.ipcheck_connected(ip),
        0,
        "a failed handshake is not counted"
    );
    // Abandoning twice (or an unknown connection) changes nothing.
    h.input(ServerInput::ClientAbandoned { conn: ConnId(1) });
    assert_eq!(h.server.ipcheck_connected(ip), 0);
}

#[test]
fn pending_admissions_are_released_by_a_restore() {
    let mut h = H::ready(unthrottled());
    let ip: std::net::IpAddr = "198.51.100.7".parse().expect("ip");
    h.input(ServerInput::ClientAdmit {
        conn: ConnId(1),
        ip,
    });
    let node = h.server.node().config().clone();
    let cfg = h.server.config().clone();
    let restored = Server::restore(h.server.clone(), node, cfg).expect("restore");
    assert!(
        !restored.is_admitted(ConnId(1)),
        "its connection stayed behind"
    );
    assert_eq!(restored.ipcheck_connected(ip), 0);
}
