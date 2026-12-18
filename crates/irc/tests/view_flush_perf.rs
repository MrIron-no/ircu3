//! View flush cost per replicated state change: ignored perf tests, run on a
//! release build (`just bench-views`).
//!
//! A single-member network with `locals` registered client connections in one channel of `members` members (the
//! rest are host-injected sessions without a connection, standing for the rest of a big network), plus sessions in
//! no channel. Each measured step is one host inject (`AWAY`, `JOIN`, `PART`) including the view flush that follows
//! it, as a runtime drives the server.
// Wall-clock timing is what this file measures.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ircu3_core::ids::{Incarnation, ServerId, SessionId, Time};
use ircu3_irc::config::ServerConfig;
use ircu3_irc::server::{ConnId, PeerInfo, Server, ServerInput, ServerOutput, ServerTimer};
use ircu3_node::config::{Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{InjectOp, Input, Output, RequestId};

const MS: u64 = 1_000_000;
const T0_WALL: u64 = 1_767_225_600_000;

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
                    panic!("perf: client {conn:?} closed: {error}")
                }
                _ => {}
            }
        }
    }

    fn input(&mut self, input: ServerInput) {
        let out = self.server.handle(self.time(), input);
        self.absorb(out);
    }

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

    fn register(&mut self, session: SessionId, nick: &str) {
        self.inject(InjectOp::Register {
            session,
            nick: nick.to_string(),
            ident: format!("~{nick}"),
            host: format!("{nick}.example.net"),
            realname: format!("Remote {nick}"),
            account: None,
            invisible: false,
        });
    }

    fn join(&mut self, session: SessionId, channel: &str) {
        self.inject(InjectOp::Join {
            session,
            channel: channel.to_string(),
            key: None,
        });
    }

    fn part(&mut self, session: SessionId, channel: &str) {
        self.inject(InjectOp::Part {
            session,
            channel: channel.to_string(),
            reason: String::new(),
        });
    }

    fn away(&mut self, session: SessionId, message: Option<String>) {
        self.inject(InjectOp::Away { session, message });
    }
}

fn node_cfg() -> NodeConfig {
    let network = NetworkConfig {
        name: "perfnet".into(),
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

fn remote(i: usize) -> SessionId {
    SessionId(0xbeef_u128 << 64 | i as u128)
}

/// A built server and the sessions a scenario measures with.
struct Scenario {
    h: Host,
    /// In no channel.
    isolated: SessionId,
    /// A member of `#big` without a connection.
    member: SessionId,
    /// In no channel: joins and parts `#big`.
    joiner: SessionId,
}

fn build(locals: usize, members: usize) -> Scenario {
    let mut cfg = ServerConfig::new("hub1.perfnet", "perfnet");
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
    assert!(h.server.node().ready(), "perf: the node is not Ready");
    let out = h.server.hold_views(true);
    h.absorb(out);
    let mut inputs = 0usize;
    let mut tick = |h: &mut Host| {
        inputs += 1;
        if inputs.is_multiple_of(200) {
            h.advance(MS);
        }
    };
    let mut sessions = Vec::new();
    for i in 0..locals {
        let conn = ConnId(i as u64 + 1);
        h.input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: format!("10.{}.{}.{}", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff),
                ..PeerInfo::default()
            },
        });
        h.input(ServerInput::ClientBytes {
            conn,
            data: format!("NICK c{i}\r\nUSER c{i} 0 * :Perf client {i}\r\n").into_bytes(),
        });
        let session = h
            .server
            .session_of(conn)
            .unwrap_or_else(|| panic!("perf: client {i} did not register"));
        sessions.push(session);
        tick(&mut h);
    }
    let others = members.saturating_sub(locals);
    for i in 0..others {
        h.register(remote(i), &format!("r{i}"));
        sessions.push(remote(i));
        tick(&mut h);
    }
    let isolated = remote(others);
    h.register(isolated, "isolated");
    let joiner = remote(others + 1);
    h.register(joiner, "joiner");
    for &s in &sessions {
        h.join(s, "#big");
        tick(&mut h);
    }
    let out = h.server.hold_views(false);
    h.absorb(out);
    h.advance(100 * MS);
    let member = *sessions.last().expect("a member");
    Scenario {
        h,
        isolated,
        member,
        joiner,
    }
}

/// Mean time of `step(i)` over `n` runs (after one warm-up run), time moving 1 ms between runs.
fn measure(s: &mut Scenario, n: usize, mut step: impl FnMut(&mut Host, usize)) -> Duration {
    step(&mut s.h, 0);
    s.h.advance(MS);
    let mut total = Duration::ZERO;
    for i in 1..=n {
        let t = Instant::now();
        step(&mut s.h, i);
        total += t.elapsed();
        s.h.advance(MS);
    }
    total / u32::try_from(n).expect("n")
}

fn away_msg(i: usize) -> Option<String> {
    i.is_multiple_of(2).then(|| format!("gone {i}"))
}

struct Row {
    isolated_away: Duration,
    member_away: Duration,
    join: Duration,
    part: Duration,
}

fn run(locals: usize, members: usize, n: usize) -> Row {
    let t = Instant::now();
    let mut s = build(locals, members);
    let built = t.elapsed();
    let (isolated, member, joiner) = (s.isolated, s.member, s.joiner);
    let isolated_away = measure(&mut s, n, |h, i| h.away(isolated, away_msg(i)));
    let member_away = measure(&mut s, n, |h, i| h.away(member, away_msg(i)));
    // Alternating, so each JOIN and each PART is timed on its own.
    let mut join = Duration::ZERO;
    let mut part = Duration::ZERO;
    for _ in 0..n {
        let t = Instant::now();
        s.h.join(joiner, "#big");
        join += t.elapsed();
        s.h.advance(MS);
        let t = Instant::now();
        s.h.part(joiner, "#big");
        part += t.elapsed();
        s.h.advance(MS);
    }
    let n32 = u32::try_from(n).expect("n");
    let row = Row {
        isolated_away,
        member_away,
        join: join / n32,
        part: part / n32,
    };
    eprintln!(
        "{locals:>5} locals / {members:>5} members (built in {built:.1?}): isolated AWAY {:>10.3?}  \
         member AWAY {:>10.3?}  JOIN {:>10.3?}  PART {:>10.3?}",
        row.isolated_away, row.member_away, row.join, row.part
    );
    row
}

/// The review's table, for the record (prints; asserts nothing).
#[test]
#[ignore = "perf: run on a release build (just bench-views)"]
fn view_flush_cost_table() {
    run(100, 100, 50);
    run(1000, 1000, 10);
    run(2000, 2000, 5);
    run(1000, 5000, 5);
}

/// The C1 gate: 1000 locals in a 2000-member channel. An isolated user's AWAY under 5 ms; a member's AWAY, a JOIN
/// and a PART of the channel under 25 ms (each tells all 1000 local members something, or may).
#[test]
#[ignore = "perf: run on a release build (just bench-views)"]
fn view_flush_meets_the_gate() {
    let row = run(1000, 2000, 10);
    assert!(
        row.isolated_away < Duration::from_millis(5),
        "an isolated user's AWAY took {:?}",
        row.isolated_away
    );
    for (what, d) in [
        ("member AWAY", row.member_away),
        ("JOIN", row.join),
        ("PART", row.part),
    ] {
        assert!(d < Duration::from_millis(25), "a {what} took {d:?}");
    }
}
