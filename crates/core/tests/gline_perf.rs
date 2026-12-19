//! G-line costs at network scale: ignored perf tests that print timings, run on a release build
//! (`just bench-glines`).
//!
//! A state with `GLINE_PERF_USERS` users (default 40 000) and `GLINE_PERF_GLINES` G-lines (default 80 000: single
//! IPs, IPv4 CIDRs, exact hosts and `*.suffix` hosts with an ident mask), none of which matches a user. Measured:
//! the registration check (apply of a `UserIntroduce`, and the lookup alone as the client layer and the node's
//! pre-check do it), JOIN of a fresh channel (the BADCHAN check), a merge of two sides (each user checked against
//! every G-line), `GlineSet` applied in bulk (expiry sweep plus finding the victims), and an out-of-order insert into
//! the log (a rewind replaying registrations).
// Wall-clock timing on one thread stands in for CPU time here.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::time::{Duration, Instant};

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, Payload, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::log::Log;
use ircu3_core::merge::{SideState, merge_sides_at};
use ircu3_core::oper::OperGrant;
use ircu3_core::rules;
use ircu3_core::state::{State, User, UserModes};

const T0: u64 = 1_767_225_600_000;
const HOUR: u64 = 3_600_000;
const OPER: SessionId = SessionId(u128::MAX - 1);

fn clock() -> Instant {
    Instant::now()
}

fn elapsed(since: Instant) -> Duration {
    since.elapsed()
}

/// The G-line a registering `user` is refused by, as the client layer and the node's pre-check look it up.
fn lookup<'a>(state: &'a State, user: &User) -> Option<&'a str> {
    state
        .glines
        .find_user(user, T0)
        .map(|(_, g)| g.reason.as_str())
}

fn env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Mean time of `n` runs of `f` after one warm-up run.
fn time<R>(label: &str, n: usize, mut f: impl FnMut(usize) -> R) -> Duration {
    std::hint::black_box(f(0));
    let t = clock();
    for i in 1..=n {
        std::hint::black_box(f(i));
    }
    let per = elapsed(t) / n as u32;
    eprintln!("{label:<64} {per:>12.3?}");
    per
}

/// A deterministic mix of the bits of `i`.
fn rnd(i: u64) -> u64 {
    let mut x = i.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03;
    x ^= x >> 31;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 29)
}

/// The `i`th G-line mask: 60% single IPs, 20% /24s, 5% /16s, 10% exact hosts, 5% `*.suffix` hosts with an ident.
fn gline_mask(i: u64) -> String {
    let r = rnd(i);
    let (a, b, c, d) = (
        11 + r % 200,
        (r >> 8) % 256,
        (r >> 16) % 256,
        (r >> 24) % 256,
    );
    match i % 20 {
        0..=11 => format!("*@{a}.{b}.{c}.{d}"),
        12..=15 => format!("*@{a}.{b}.{c}.0/24"),
        16 => format!("*@{a}.{b}.0.0/16"),
        17 | 18 => format!("*@host{i}.badisp{}.example.net", r % 500),
        _ => format!("~bot{i}@*.isp{}.example.org", r % 900),
    }
}

fn stamp(wall_ms: u64, server: u32) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

fn event(origin: u32, seq: u64, wall_ms: u64, session: SessionId, payload: Payload) -> Event {
    Event {
        origin: OriginId {
            server: ServerId(origin),
            incarnation: Incarnation(1),
        },
        seq,
        stamp: stamp(wall_ms, origin),
        session: Some((session, Generation(0))),
        payload,
    }
}

/// The `i`th user's `UserIntroduce`: an address in 11-210.x.x.x drawn apart from the G-line masks, and a host under
/// `example.com` (no host G-line matches).
fn introduce(i: u64) -> (SessionId, Payload) {
    let r = rnd(i | (1 << 48));
    let sid = SessionId(u128::from(i) + 1);
    let payload = Payload::UserIntroduce {
        account_id: 0,
        account_flags: 0,
        session: sid,
        nick: format!("nick{i}"),
        ident: format!("~u{i}"),
        host: format!("host{i}.pool{}.example.com", i % 900),
        ip: format!(
            "{}.{}.{}.{}",
            11 + r % 200,
            (r >> 8) % 256,
            (r >> 16) % 256,
            (r >> 24) % 256
        ),
        realname: format!("Real Name {i}"),
        account: None,
        umodes: UserModes::default(),
        tls: false,
        invisible: false,
    };
    (sid, payload)
}

fn add_users(state: &mut State, range: std::ops::Range<u64>) {
    for i in range {
        let (sid, payload) = introduce(i);
        apply(state, &event(2, i + 1, T0 - HOUR, sid, payload));
    }
}

/// G-lines `0..n` written into `state` (set an hour ago, expiring in an hour). A few match users by chance.
fn add_glines(state: &mut State, n: usize) {
    for i in 0..n as u64 {
        let g = rules::make_gline(
            &gline_mask(i),
            "AUTO: drones/floodbot detected",
            T0 + HOUR,
            0,
            true,
            "OperNick",
            stamp(T0 - HOUR, 1),
        )
        .expect("mask");
        state.glines.insert(g.key(), g);
    }
}

/// A global operator (`GLINE`) to set G-lines, at an address and host no G-line here matches.
fn add_oper(state: &mut State) {
    let intro = Payload::UserIntroduce {
        account_id: 0,
        account_flags: 0,
        session: OPER,
        nick: "oper".into(),
        ident: "oper".into(),
        host: "oper.example.com".into(),
        ip: "10.0.0.1".into(),
        realname: "Oper".into(),
        account: None,
        umodes: UserModes::default(),
        tls: false,
        invisible: false,
    };
    apply(state, &event(1, 1, T0 - HOUR, OPER, intro));
    let mode = Payload::UserMode {
        session: OPER,
        changes: vec![UserModeChange::Oper {
            grant: OperGrant::Service {
                class: "oper".into(),
                scope: None,
            },
        }],
    };
    apply(state, &event(1, 2, T0 - HOUR, OPER, mode));
}

fn sizes() -> (usize, usize) {
    (
        env("GLINE_PERF_USERS", 40_000),
        env("GLINE_PERF_GLINES", 80_000),
    )
}

fn base(users: usize, glines: usize) -> State {
    let mut state = State::new();
    add_users(&mut state, 0..users as u64);
    add_oper(&mut state);
    add_glines(&mut state, glines);
    eprintln!(
        "state: {} users, {} G-lines",
        state.users.len(),
        state.glines.len()
    );
    state
}

/// The registration check, as apply runs it on every node and the client layer and the node's pre-check before it.
#[test]
#[ignore = "perf: run with --release --ignored --nocapture"]
fn registration_check() {
    let (users, glines) = sizes();
    let mut state = base(users, glines);
    let n = env("GLINE_PERF_RUNS", 200);
    let probe = {
        let (_, payload) = introduce(10_000_000);
        let Payload::UserIntroduce {
            ident,
            host,
            ip,
            realname,
            ..
        } = payload
        else {
            unreachable!()
        };
        let mut u = state.users.values().next().expect("a user").clone();
        (u.ident, u.host, u.ip, u.realname) = (ident, host, ip, realname);
        u
    };
    let probe: &User = &probe;
    time(
        "registration lookup (client layer, node pre-check)",
        n,
        |_| lookup(&state, probe),
    );
    time("apply UserIntroduce (G-line check in apply)", n, |i| {
        let (sid, payload) = introduce(10_000_000 + i as u64);
        apply(&mut state, &event(3, i as u64 + 1, T0, sid, payload));
    });
}

/// JOIN of a channel no BADCHAN G-line names.
#[test]
#[ignore = "perf: run with --release --ignored --nocapture"]
fn join_badchan_check() {
    let (users, glines) = sizes();
    let mut state = base(users, glines);
    let n = env("GLINE_PERF_RUNS", 200);
    let member = SessionId(1);
    time(
        "apply ChannelJoin of a new channel (BADCHAN check)",
        n,
        |i| {
            let join = Payload::ChannelJoin {
                session: member,
                channel: format!("#fresh{i}"),
                key: None,
            };
            apply(
                &mut state,
                &event(2, 1_000_000 + i as u64, T0, member, join),
            );
        },
    );
}

/// A merge of two sides, each holding half the users and all the G-lines: every user is checked.
#[test]
#[ignore = "perf: run with --release --ignored --nocapture"]
fn merge_enforcement() {
    let (users, glines) = sizes();
    let users = env("GLINE_PERF_MERGE_USERS", users);
    let half = (users / 2) as u64;
    let side = |range: std::ops::Range<u64>, glines: usize| {
        let mut s = State::new();
        add_users(&mut s, range);
        add_glines(&mut s, glines);
        SideState { state: s }
    };
    let at = Some(stamp(T0, 1));
    for g in [0, glines] {
        let sides = [side(0..half, g), side(half..2 * half, g)];
        let t = clock();
        let out = merge_sides_at(&sides, at);
        let took = elapsed(t);
        eprintln!(
            "{:<64} {took:>12.3?}",
            format!("merge_sides_at, {} users, {g} G-lines", 2 * half)
        );
        eprintln!("  users after: {}", out.state.users.len());
    }
}

/// `GlineSet` in bulk into the full state: each finds its victims and sweeps expired records.
#[test]
#[ignore = "perf: run with --release --ignored --nocapture"]
fn bulk_gline_apply() {
    let (users, glines) = sizes();
    let mut state = base(users, glines);
    let n = env("GLINE_PERF_BULK", 1000);
    let before = state.glines.len();
    let mut seq = 10;
    time(
        &format!("apply GlineSet (mixed masks) into {glines} G-lines, per event"),
        n,
        |i| {
            seq += 1;
            let set = Payload::GlineSet {
                session: OPER,
                mask: gline_mask(1_000_000 + i as u64),
                reason: "AUTO: bulk".into(),
                expire_ms: T0 + HOUR,
                lifetime_ms: 0,
                active: Some(true),
            };
            apply(&mut state, &event(1, seq, T0, OPER, set));
        },
    );
    eprintln!(
        "G-lines {before} -> {}, users {}",
        state.glines.len(),
        state.users.len()
    );
}

/// A whole burst of `GLINE_PERF_BURST` G-lines (default: as many as `GLINE_PERF_GLINES`) set one event at a time
/// into a state with the users and no G-lines.
#[test]
#[ignore = "perf: run with --release --ignored --nocapture"]
fn bulk_gline_burst() {
    let (users, glines) = sizes();
    let n = env("GLINE_PERF_BURST", glines);
    let mut state = base(users, 0);
    let t = clock();
    for i in 0..n as u64 {
        let set = Payload::GlineSet {
            session: OPER,
            mask: gline_mask(i),
            reason: "AUTO: burst".into(),
            expire_ms: T0 + HOUR,
            lifetime_ms: 0,
            active: Some(true),
        };
        apply(&mut state, &event(1, 10 + i, T0, OPER, set));
    }
    let took = elapsed(t);
    eprintln!(
        "{:<64} {took:>12.3?}",
        format!("burst of {n} GlineSet into {users} users")
    );
    eprintln!(
        "G-lines {}, users {} (some G-lines match users)",
        state.glines.len(),
        state.users.len()
    );
}

/// An event inserted before `GLINE_PERF_REPLAY` (default 200) registrations: the log rewinds and replays them.
#[test]
#[ignore = "perf: run with --release --ignored --nocapture"]
fn rewind_replays_registrations() {
    let (users, glines) = sizes();
    let state = base(users, glines);
    state.validate().expect("valid");
    let mut log = Log::new(state);
    let n = env("GLINE_PERF_REPLAY", 200) as u64;
    let wall = T0 + 10_000;
    let t = clock();
    for i in 0..n {
        let (sid, payload) = introduce(20_000_000 + i);
        log.insert(event(3, i + 1, wall + 2 * i, sid, payload));
    }
    eprintln!(
        "{:<64} {:>12.3?}",
        "in-order UserIntroduce insert, per event",
        elapsed(t) / n as u32
    );
    let (sid, payload) = introduce(30_000_000);
    let t = clock();
    log.insert(event(4, 1, wall - 1, sid, payload));
    eprintln!(
        "{:<64} {:>12.3?}",
        format!("out-of-order insert rewinding {n} registrations"),
        elapsed(t)
    );
    eprintln!("rewinds: {}", log.counters().rewinds);
}
