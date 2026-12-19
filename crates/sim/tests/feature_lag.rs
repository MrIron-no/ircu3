//! Features under link lag, jitter and loss (`World::impair`, `World::blackhole`, `World::set_p10_lag`).
//!
//! Lag profiles, applied to the split topology (hubs h1-h3 in a triangle, leaves l1 on h1+h2 and l2 on h2+h3):
//!
//! - **A**: every link 300-800 ms one way, uniform jitter;
//! - **B**: one leaf's links at 1.5 s each way;
//! - **C**: one hub's links oscillating between 1 and 3 s in 250 ms steps;
//! - **D**: every link 400 ms with 5% loss per transmission (TCP retransmissions, head-of-line blocking);
//! - **E**: attacks lasting minutes: a leaf, a hub or the P10 gateway black-holed or at 30 s+ latency, or at 20-50%
//!   loss, and then recovering.
//!
//! Lag below the reachability timeout (A-D) must not split anything: no promotion, no `HYDRA DETACHED`, no QUIT, no
//! P10 link drop, and every message arrives exactly once. Under E the attacked server is cut off: what the split rules
//! say happens (the standby elsewhere takes over, the P10 link closes within the hub lease, holds expire), safely,
//! and everything converges once the attack ends. Each scenario prints what it measured (`--nocapture`).

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::event::Payload;
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::netconfig;
use ircu3_irc::config::ResumeConfig;
use ircu3_irc::server::ConnId;
use ircu3_node::config::{NodeConfig, Role};
use ircu3_node::io::{Input, RequestId};
use ircu3_sim::net::{Impairment, ramped_triangle_ms};
use ircu3_sim::oracle::{SafetyOracle, accepting, run_observed};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, network_config, seed_range_capped};

const SECRET: [u8; 32] = [7; 32];
const MS: u64 = 1_000_000;
const NODES: [&str; 5] = ["h1", "h2", "h3", "l1", "l2"];
const IP: &str = "192.0.2.7";
const HYDRA_CAPS: &str = "undernet.org/hydra message-tags echo-message server-time sasl";

fn links() -> Vec<(String, String)> {
    [
        ("h1", "h2"),
        ("h2", "h3"),
        ("h1", "h3"),
        ("h1", "l1"),
        ("h2", "l1"),
        ("h2", "l2"),
        ("h3", "l2"),
    ]
    .iter()
    .map(|(x, y)| (x.to_string(), y.to_string()))
    .collect()
}

fn config(name: &str) -> NodeConfig {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let mut network = network_config(&members, &links());
    for m in &mut network.members {
        if m.name.starts_with('l') {
            m.role = Role::Leaf;
        }
        m.client_address = Some(format!("{}:6697", m.name));
    }
    let id = members
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, id)| *id)
        .expect("a member");
    let mut c = NodeConfig::with_defaults(name, id, network);
    c.admin_key = Some(netconfig::public_key(&SECRET));
    c
}

/// The split topology booted with signed config 1 applied.
fn world(seed: u64) -> World {
    world_with(seed, WorldOptions::default())
}

/// [`world`] with `options`.
fn world_with(seed: u64, options: WorldOptions) -> World {
    let specs = NODES
        .iter()
        .map(|n| SimNodeSpec {
            name: n.to_string(),
            config: config(n),
        })
        .collect();
    let mut w = World::with_options(seed, specs, links(), options);
    w.run_for_ms(BOOT_MS + 4_000);
    let net = config("h1")
        .network
        .to_net_config(1, netconfig::public_key(&SECRET));
    w.input(
        "h1",
        Input::ProposeNetworkConfig {
            request: RequestId(1 << 40),
            signature: net.sign(&SECRET),
            config: net,
            expect_head: None,
        },
    )
    .expect("h1 exists");
    w.run_for_ms(1_000);
    for n in NODES {
        assert!(w.snapshot(n).expect("alive").state.network.is_some());
    }
    w
}

fn assert_converged(w: &World, what: &str) {
    let first = w.snapshot("h1").expect("alive").state_hash;
    for n in NODES {
        let snap = w.snapshot(n).expect("alive");
        assert!(snap.halted.is_none(), "{what}: {n} halted");
        assert_eq!(snap.state_hash, first, "{what}: {n} diverged");
    }
}

fn send(w: &mut World, c: ConnId, text: &str) {
    w.client_send(c, format!("{text}\r\n").as_bytes());
}

/// The lines `c` received, answering the server's `PING`s as a live client does (runs lasting minutes would
/// otherwise end in a ping timeout).
fn take(w: &mut World, c: ConnId) -> Vec<String> {
    let lines = w.client_take_lines(c);
    for l in &lines {
        if let Some(arg) = untagged(l).strip_prefix("PING ") {
            send(w, c, &format!("PONG {arg}"));
        }
    }
    lines
}

fn observe_for(w: &mut World, o: &mut SafetyOracle, ms: u64) {
    let until = w.now().mono_ns + ms * MS;
    run_observed(w, until, o);
}

/// Observes `ms`, and on until every server shows every other and all hold the same state at the end of `ms` of
/// observation, for at most the longest flap-damping hold (`FLAP_HOLD_MAX_MS`: links that kept failing during an
/// attack stay held down for a while after it, and a link may fail again just after it) and twice `ms`.
fn recover(w: &mut World, o: &mut SafetyOracle, ms: u64) {
    let start = w.now().mono_ns;
    let budget = (ircu3_node::node::FLAP_HOLD_MAX_MS + 2 * ms) * MS;
    observe_for(w, o, ms);
    while !healed(w) && w.now().mono_ns - start < budget {
        while !healed(w) && w.now().mono_ns - start < budget {
            observe_for(w, o, 1_000);
        }
        observe_for(w, o, ms);
    }
}

fn healed(w: &World) -> bool {
    let hash = |n: &str| w.snapshot(n).map(|s| s.state_hash);
    NODES.iter().all(|n| {
        w.node(n)
            .is_some_and(|node| node.visible().len() == NODES.len())
            && hash(n) == hash("h1")
    })
}

fn assert_safe(w: &World, o: &mut SafetyOracle, what: &str) {
    o.finish(w.now().mono_ns);
    let found: Vec<String> = o.overlaps().iter().map(|x| x.to_string()).collect();
    assert!(found.is_empty(), "{what}: SAFETY: {found:#?}");
}

/// The parameters after `HYDRA <sub>` of the first such line.
fn hydra_args(lines: &[String], sub: &str) -> Option<Vec<String>> {
    lines.iter().find_map(|l| {
        let (_, rest) = l.split_once(&format!(" HYDRA {sub}"))?;
        Some(rest.split_whitespace().map(str::to_string).collect())
    })
}

/// Lines without their tags.
fn untagged(l: &str) -> &str {
    match l.split_once(' ') {
        Some((tags, rest)) if tags.starts_with('@') => rest,
        _ => l,
    }
}

/// Lines about `nick` that are a QUIT, JOIN or KILL.
fn quit_or_join<'a>(lines: &'a [String], nick: &str) -> Vec<&'a String> {
    let prefix = format!(":{nick}!");
    lines
        .iter()
        .filter(|l| {
            let l = untagged(l);
            l.starts_with(&prefix) && (l.contains(" QUIT ") || l.contains(" JOIN "))
        })
        .collect()
}

/// How often each `PRIVMSG <target> :<prefix>N` arrived, by N.
fn counts(lines: &[String], target: &str, prefix: &str) -> BTreeMap<u32, u32> {
    let needle = format!(" PRIVMSG {target} :{prefix}");
    let mut out = BTreeMap::new();
    for l in lines {
        if let Some((_, n)) = untagged(l).split_once(&needle)
            && let Ok(n) = n.trim().parse::<u32>()
        {
            *out.entry(n).or_insert(0) += 1;
        }
    }
    out
}

/// Every one of `0..n` exactly once.
fn assert_exactly_once(got: &BTreeMap<u32, u32>, n: u32, what: &str) {
    let missing: Vec<u32> = (0..n).filter(|k| !got.contains_key(k)).collect();
    let dup: Vec<(&u32, &u32)> = got.iter().filter(|(_, c)| **c != 1).collect();
    assert!(
        missing.is_empty() && dup.is_empty(),
        "{what}: missing {missing:?}, duplicated {dup:?}"
    );
}

// ---- Lag profiles ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    A,
    /// 1.5 s on everything the leaf sends (`tc netem` on the leaf's interface).
    B,
    /// 1.5 s each way on every link of the leaf (a round trip of 3 s).
    B2,
    C,
    D,
}

const PROFILES: [Profile; 5] = [Profile::A, Profile::B, Profile::B2, Profile::C, Profile::D];

/// Applies `p` at `t_ms` after its start (C changes over time; the others are set once). `leaf` and `hub` are the
/// targets of B and C.
fn apply(w: &mut World, p: Profile, t_ms: u64, leaf: &str, hub: &str) {
    match p {
        Profile::A if t_ms == 0 => {
            for (a, b) in links() {
                w.impair_link(
                    &a,
                    &b,
                    Impairment {
                        delay_ms: 300,
                        jitter_ms: 500,
                        loss_pct: 0,
                        ..Impairment::default()
                    },
                );
            }
        }
        Profile::B if t_ms == 0 => {
            for (a, b) in links() {
                let lag = Impairment {
                    delay_ms: 1_500,
                    jitter_ms: 0,
                    loss_pct: 0,
                    ..Impairment::default()
                };
                if a == leaf {
                    w.impair(&a, &b, lag);
                } else if b == leaf {
                    w.impair(&b, &a, lag);
                }
            }
        }
        Profile::B2 if t_ms == 0 => w.impair_node(
            leaf,
            Impairment {
                delay_ms: 1_500,
                jitter_ms: 0,
                loss_pct: 0,
                ..Impairment::default()
            },
        ),
        Profile::C if t_ms.is_multiple_of(500) => {
            // Up to 1 s, then a triangle wave 1 s -> 3 s -> 1 s, one 250 ms step per beacon interval.
            let base_ms = ramped_triangle_ms(t_ms, 1_000, 3_000, 250, 500);
            w.impair_node(
                hub,
                Impairment {
                    delay_ms: base_ms,
                    jitter_ms: 0,
                    loss_pct: 0,
                    ..Impairment::default()
                },
            );
        }
        Profile::D if t_ms == 0 => {
            for (a, b) in links() {
                w.impair_link(
                    &a,
                    &b,
                    Impairment {
                        delay_ms: 400,
                        jitter_ms: 0,
                        loss_pct: 5,
                        ..Impairment::default()
                    },
                );
            }
        }
        _ => {}
    }
}

/// Runs `ms` under profile `p` (started at `*t`), observing the oracle in 50 ms steps; `each` sees every step.
#[allow(clippy::too_many_arguments)]
fn run_profile(
    w: &mut World,
    o: &mut SafetyOracle,
    p: Profile,
    t: &mut u64,
    ms: u64,
    leaf: &str,
    hub: &str,
    mut each: impl FnMut(&mut World, u64),
) {
    let end = *t + ms;
    while *t < end {
        apply(w, p, *t, leaf, hub);
        observe_for(w, o, 50);
        *t += 50;
        each(w, *t);
    }
}

// ---- Hydra ----

/// A connection from `IP` to `node`, logged in as alice with the Hydra caps (negotiation still open).
fn hydra_conn(w: &mut World, node: &str) -> ConnId {
    let c = w.client_open_with(node, Some(IP), true);
    let plain = BASE64.encode("\0alice\0alice-secret");
    w.client_send(
        c,
        format!(
            "CAP LS 302\r\nCAP REQ :{HYDRA_CAPS}\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE {plain}\r\n"
        )
        .as_bytes(),
    );
    w.run_for_ms(50);
    c
}

struct Clients {
    primary: ConnId,
    standby: ConnId,
    bob: ConnId,
    sid: SessionId,
}

/// alice's primary on l1 and acked standby on l2, both in `#h` with bob on `bob_on`.
fn hydra_setup(w: &mut World, bob_on: &str) -> Clients {
    let primary = hydra_conn(w, "l1");
    send(w, primary, "NICK alice\r\nUSER alice 0 * :Alice\r\nCAP END");
    let bob = w.client_open(bob_on);
    send(w, bob, "NICK bob\r\nUSER bob 0 * :Bob");
    w.run_for_ms(300);
    send(w, primary, "JOIN #h");
    w.run_for_ms(300);
    send(w, bob, "JOIN #h");
    w.run_for_ms(500);
    let lines = w.client_take_lines(primary);
    let session = hydra_args(&lines, "SESSION").expect("HYDRA SESSION at CAP END");
    let token = hydra_args(&lines, "TOKEN").expect("HYDRA TOKEN");
    let standby = hydra_conn(w, "l2");
    send(
        w,
        standby,
        &format!("HYDRA ATTACH {} {}\r\nCAP END", session[0], token[1]),
    );
    w.run_for_ms(1_000);
    let lines = w.client_take_lines(standby);
    assert!(hydra_args(&lines, "STANDBY").is_some(), "{lines:?}");
    let sid: SessionId = session[0].parse().expect("sid");
    let h = w.snapshot("h1").expect("alive").state.users[&sid]
        .hydra
        .clone()
        .expect("hydra");
    assert!(h.standbys.len() == 1 && h.standbys.values().all(|s| s.acked));
    w.client_take_lines(bob);
    Clients {
        primary,
        standby,
        bob,
        sid,
    }
}

/// Measurements of one Hydra run.
#[derive(Debug, Default)]
struct HydraReport {
    /// Longest stretch (ms) in which l1 would not accept a command of alice's.
    longest_gap_ms: u64,
    /// Worst and mean delivery latency (ms) of bob's messages at alice's primary.
    worst_ms: u64,
    mean_ms: u64,
    /// `Partition` and `Merge` events created during the run, as `(origin server, side or "merge")`.
    splits: Vec<String>,
    /// The standby was told `HYDRA PRIMARY`; the primary was told `HYDRA DETACHED <reason>`.
    promoted: bool,
    detached: Option<String>,
    /// Messages a connection never got.
    lost: Vec<String>,
    /// alice's generation at the end.
    generation: u32,
}

/// The `Partition`s and `Merge`s created from `since` on (an index into `created_events`).
fn splits_since(w: &World, since: usize) -> Vec<String> {
    w.created_events()[since..]
        .iter()
        .filter_map(|e| match &e.payload {
            Payload::Partition { side, .. } => Some(format!(
                "s{} partition {:?}",
                e.origin.server.0,
                side.iter().map(|s| s.0).collect::<Vec<_>>()
            )),
            Payload::Merge { .. } => Some(format!("s{} merge", e.origin.server.0)),
            _ => None,
        })
        .collect()
}

/// Hydra under lag profile `p` (A-D): alice (primary l1, standby l2) and bob (h3) talk both ways for 30 s. Nothing
/// may split: the standby is never promoted, the primary never detached, nobody sees alice QUIT or JOIN, every
/// message arrives exactly once at each of alice's connections and at bob, l1 keeps accepting alice's commands
/// (its lease never lapses), and the oracle finds no overlap. The lag is then lifted and the network converges.
fn hydra_under(seed: u64, p: Profile) -> HydraReport {
    let what = format!("hydra {p:?} seed {seed}");
    let mut w = world(seed);
    let c = hydra_setup(&mut w, "h3");
    let mut o = SafetyOracle::new();
    observe_for(&mut w, &mut o, 500);
    let since = w.created_events().len();
    let mut t = 0;
    // Let the profile settle in before measuring (C starts at its low point).
    run_profile(&mut w, &mut o, p, &mut t, 3_000, "l1", "h2", |_, _| {});
    let (mut primary, mut standby, mut bob) = (Vec::new(), Vec::new(), Vec::new());
    let mut r = HydraReport::default();
    let mut gap = 0;
    let mut sent_at = BTreeMap::new();
    let mut latencies = Vec::new();
    let n = 30;
    let mut k = 0;
    run_profile(&mut w, &mut o, p, &mut t, 33_000, "l1", "h2", |w, t| {
        if t.is_multiple_of(1_000) && k < n {
            send(w, c.bob, &format!("PRIVMSG #h :b{k}"));
            send(w, c.primary, &format!("PRIVMSG #h :a{k}"));
            sent_at.insert(k, t);
            k += 1;
        }
        let lines = w.client_take_lines(c.primary);
        for (m, _) in counts(&lines, "#h", "b") {
            if let Some(at) = sent_at.get(&m) {
                latencies.push(t - at);
            }
        }
        primary.extend(lines);
        standby.extend(w.client_take_lines(c.standby));
        bob.extend(w.client_take_lines(c.bob));
        let l1 = w.node("l1").expect("alive");
        if accepting(l1, w.now()).contains_key(&c.sid) {
            gap = 0;
        } else {
            gap += 50;
            r.longest_gap_ms = r.longest_gap_ms.max(gap);
        }
    });
    w.clear_impairments();
    observe_for(&mut w, &mut o, 10_000);
    primary.extend(w.client_take_lines(c.primary));
    standby.extend(w.client_take_lines(c.standby));
    bob.extend(w.client_take_lines(c.bob));
    r.worst_ms = latencies.iter().copied().max().unwrap_or(0);
    r.mean_ms = latencies.iter().sum::<u64>() / latencies.len().max(1) as u64;
    r.splits = splits_since(&w, since);
    // Always: no overlap, convergence, nobody sees alice leave, nothing duplicated.
    assert_converged(&w, &what);
    assert_safe(&w, &mut o, &what);
    assert!(
        quit_or_join(&bob, "alice").is_empty(),
        "{what}: {:?}",
        quit_or_join(&bob, "alice")
    );
    let mut lost = Vec::new();
    for (who, lines, prefix) in [
        ("bob", &bob, "a"),
        ("primary", &primary, "b"),
        ("standby", &standby, "b"),
    ] {
        let got = counts(lines, "#h", prefix);
        assert!(
            got.values().all(|c| *c == 1),
            "{what}: {who} got duplicates: {got:?}"
        );
        let missing: Vec<u32> = (0..n).filter(|k| !got.contains_key(k)).collect();
        if !missing.is_empty() {
            lost.push(format!("{who} missed {prefix}{missing:?}"));
        }
    }
    r.promoted = hydra_args(&standby, "PRIMARY").is_some();
    r.detached = hydra_args(&primary, "DETACHED").map(|a| a.join(" "));
    r.lost = lost;
    r.generation = w.snapshot("h1").expect("alive").state.users[&c.sid]
        .generation
        .0;
    eprintln!("{what}: {r:?}");
    r
}

/// Under lag below the reachability timeout nothing splits and nothing moves.
fn assert_unmoved(r: &HydraReport, what: &str) {
    let cfg = config("h1");
    assert!(r.splits.is_empty(), "{what}: split under lag: {r:?}");
    assert!(!r.promoted && r.detached.is_none(), "{what}: moved: {r:?}");
    assert!(r.lost.is_empty(), "{what}: lost: {r:?}");
    assert_eq!(r.generation, 0, "{what}: {r:?}");
    // The lease counts from when l1 sent the beacon a hub echoes, so it lapses briefly once the echo's round trip
    // (both one-way delays, the hub's beacon phase and head-of-line blocking) nears `hydra_lease_ms`: commands wait
    // then, but the primary is never detached, which takes a lapse longer than the isolation grace.
    assert!(
        r.longest_gap_ms < cfg.reachability_timeout_ms + cfg.partition_settle_ms,
        "{what}: {r:?}"
    );
}

#[test]
fn hydra_under_lag_profiles_a_to_d() {
    for seed in seed_range_capped(2) {
        for p in PROFILES {
            let r = hydra_under(seed, p);
            let what = format!("hydra {p:?} seed {seed}");
            if p == Profile::B2 {
                // A round trip of 3 s to every hub of the domain: no echo is ever younger than `hydra_lease_ms`, so
                // the lease never holds (a limit of an echo-based lease, which cannot tell a late echo from a hub
                // that stopped hearing us). The primary is detached as isolated once the grace runs out and the
                // session moves to the standby on l2 without a split or a QUIT; the commands it held are dropped.
                assert!(r.splits.is_empty(), "{what}: {r:?}");
                assert!(
                    r.promoted && r.detached.as_deref() == Some("ISOLATED"),
                    "{what}: {r:?}"
                );
                assert_eq!(r.generation, 1, "{what}: {r:?}");
            } else {
                assert_unmoved(&r, &what);
            }
        }
    }
}

/// Regression: a quiet network goes over to the idle beacon interval after 30 s, and an idle hub echoed l1's last
/// heartbeat-interval beacons only every 2 s, so l1's lease lapsed under profiles A and B each time the network went
/// quiet (alice's commands held, her view frozen). Hubs keep the heartbeat while l1 does: over two quiet minutes,
/// with one line from alice every 40 s (each wakes the network up), l1 keeps accepting her commands throughout.
#[test]
fn hydra_lease_holds_on_a_quiet_lagged_network() {
    for seed in seed_range_capped(2) {
        for p in [Profile::A, Profile::B, Profile::C, Profile::D] {
            let what = format!("quiet hydra {p:?} seed {seed}");
            let mut w = world(seed);
            let c = hydra_setup(&mut w, "h3");
            let mut o = SafetyOracle::new();
            let (mut gap, mut longest, mut t) = (0, 0, 0);
            let mut standby = Vec::new();
            run_profile(&mut w, &mut o, p, &mut t, 120_000, "l1", "h2", |w, t| {
                if t.is_multiple_of(40_000) {
                    send(w, c.primary, &format!("PRIVMSG #h :at {t}"));
                }
                take(w, c.primary);
                take(w, c.bob);
                standby.extend(take(w, c.standby));
                let l1 = w.node("l1").expect("alive");
                if accepting(l1, w.now()).contains_key(&c.sid) {
                    gap = 0;
                } else {
                    gap += 50;
                    longest = longest.max(gap);
                }
            });
            eprintln!("{what}: longest gap {longest} ms");
            assert!(hydra_args(&standby, "PRIMARY").is_none(), "{what}");
            // D: a retransmission stall may still delay an echo past the lease.
            if p != Profile::D {
                assert_eq!(longest, 0, "{what}: l1 stopped accepting");
            }
            assert_safe(&w, &mut o, &what);
        }
    }
}

/// A Hydra session started under lag (registration, `CAP END`, `JOIN` and lines at once, the observer having
/// joined just before on another server) loses none of its first lines: each reaches the observer once.
#[test]
fn a_new_hydra_sessions_first_lines_reach_an_observer_under_lag() {
    for seed in seed_range_capped(4) {
        for p in PROFILES {
            let mut w = world(seed);
            let mut o = SafetyOracle::new();
            let mut t = 0;
            run_profile(&mut w, &mut o, p, &mut t, 3_000, "l1", "h2", |_, _| {});
            let bob = w.client_open("h3");
            send(&mut w, bob, "NICK bob\r\nUSER bob 0 * :Bob\r\nJOIN #h");
            run_profile(&mut w, &mut o, p, &mut t, 1_000, "l1", "h2", |_, _| {});
            let alice = hydra_conn(&mut w, "l1");
            send(
                &mut w,
                alice,
                "NICK alice\r\nUSER alice 0 * :Alice\r\nCAP END\r\nJOIN #h",
            );
            let mut lines = Vec::new();
            let mut k = 0;
            run_profile(&mut w, &mut o, p, &mut t, 20_000, "l1", "h2", |w, t| {
                if t.is_multiple_of(1_000) && k < 10 {
                    send(w, alice, &format!("PRIVMSG #h :t{k}"));
                    k += 1;
                }
                take(w, alice);
                lines.extend(take(w, bob));
            });
            let got = counts(&lines, "#h", "t");
            assert_exactly_once(&got, 10, &format!("first lines {p:?} seed {seed}"));
        }
    }
}

// ---- Profile E: attacks lasting minutes ----

/// What an attack does to every link of its target, both ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attack {
    /// Nothing gets through until the attack ends; then what was sent arrives (if the connection survived).
    Blackhole,
    /// Every byte takes this long (ms).
    Latency(u64),
    /// Loss per transmission (percent), on top of 100 ms.
    Loss(u8),
}

fn neighbours(node: &str) -> Vec<String> {
    links()
        .into_iter()
        .filter_map(|(a, b)| {
            if a == node {
                Some(b)
            } else if b == node {
                Some(a)
            } else {
                None
            }
        })
        .collect()
}

fn attack_start(w: &mut World, node: &str, a: Attack) {
    match a {
        Attack::Blackhole => {
            for n in neighbours(node) {
                w.blackhole(node, &n);
                w.blackhole(&n, node);
            }
        }
        Attack::Latency(ms) => w.impair_node(
            node,
            Impairment {
                delay_ms: ms,
                jitter_ms: 0,
                loss_pct: 0,
                ..Impairment::default()
            },
        ),
        Attack::Loss(pct) => w.impair_node(
            node,
            Impairment {
                delay_ms: 100,
                jitter_ms: 0,
                loss_pct: pct,
                ..Impairment::default()
            },
        ),
    }
}

fn attack_end(w: &mut World, node: &str) {
    for n in neighbours(node) {
        w.release_blackhole(node, &n);
        w.release_blackhole(&n, node);
    }
    w.impair_node(node, Impairment::default());
}

/// Peak sizes seen on any node while under attack: the event log and archive, and bytes held for a black-holed
/// direction (what a sender's socket buffer would hold).
#[derive(Debug, Default)]
struct Peaks {
    log_len: u64,
    archive_len: u64,
    held_bytes: usize,
}

impl Peaks {
    fn sample(&mut self, w: &World) {
        for n in NODES {
            if let Some(s) = w.snapshot(n) {
                self.log_len = self.log_len.max(s.log_len);
                self.archive_len = self.archive_len.max(s.archive_len);
            }
            for m in neighbours(n) {
                self.held_bytes = self.held_bytes.max(w.blackhole_bytes(n, &m));
            }
        }
    }
}

/// Bounds on what minutes of disconnection may pile up (the defaults keep 100 000 events at most; a quiet network
/// under attack creates a few hundred).
fn assert_bounded(p: &Peaks, what: &str) {
    assert!(p.log_len < 20_000, "{what}: {p:?}");
    assert!(p.archive_len < 20_000, "{what}: {p:?}");
}

#[derive(Debug, Default)]
struct AttackReport {
    /// When the standby was promoted / the primary detached, ms after the attack started.
    promoted_ms: Option<u64>,
    detached: Option<(u64, String)>,
    /// Worst delivery latency (ms) of bob's messages at the connection that is alice's primary at the time, while
    /// the attack lasted (from the promotion on, for an attack on the primary's server).
    worst_ms: u64,
    splits: usize,
    peaks: Peaks,
}

/// Hydra under attack `a` on `target` for `minutes`: alice's primary on l1, her standby on l2, bob on h3 sending to
/// `#h` every second. An attack on l1 (alice's primary) cuts it off: the hubs partition it away and promote the
/// standby on l2 within the takeover budget, l1 detaches its primary as isolated, and bob's lines keep reaching alice
/// through l2. An attack on hub h2 moves nothing (l1's lease holds through h1, and no side keeps alice's whole
/// domain). When the attack ends the network converges on one alice; the old primary does not come back, nobody saw
/// her QUIT, no message reached a connection twice, and the oracle found no overlap.
fn hydra_attack(seed: u64, target: &str, a: Attack, minutes: u64) -> AttackReport {
    let what = format!("hydra attack {a:?} on {target} seed {seed}");
    let mut w = world(seed);
    let c = hydra_setup(&mut w, "h3");
    let mut o = SafetyOracle::new();
    observe_for(&mut w, &mut o, 500);
    let since = w.created_events().len();
    let mut r = AttackReport::default();
    attack_start(&mut w, target, a);
    let (mut primary, mut standby, mut bob) = (Vec::new(), Vec::new(), Vec::new());
    let mut sent_at = BTreeMap::new();
    let mut k = 0u32;
    let mut t = 0;
    while t < minutes * 60_000 {
        if t.is_multiple_of(1_000) {
            send(&mut w, c.bob, &format!("PRIVMSG #h :b{k}"));
            sent_at.insert(k, t);
            k += 1;
        }
        observe_for(&mut w, &mut o, 50);
        t += 50;
        let p = take(&mut w, c.primary);
        let s = take(&mut w, c.standby);
        if r.promoted_ms.is_none() && hydra_args(&s, "PRIMARY").is_some() {
            r.promoted_ms = Some(t);
        }
        if r.detached.is_none()
            && let Some(args) = hydra_args(&p, "DETACHED")
        {
            r.detached = Some((t, args.join(" ")));
        }
        // Latency at alice's current primary: l1 until a promotion, l2 after it.
        let current = if r.promoted_ms.is_some() { &s } else { &p };
        if target != "l1" || r.promoted_ms.is_some() {
            for (m, _) in counts(current, "#h", "b") {
                if let Some(at) = sent_at.get(&m) {
                    r.worst_ms = r.worst_ms.max(t - at);
                }
            }
        }
        primary.extend(p);
        standby.extend(s);
        bob.extend(take(&mut w, c.bob));
        if t.is_multiple_of(5_000) {
            r.peaks.sample(&w);
        }
    }
    attack_end(&mut w, target);
    recover(&mut w, &mut o, 60_000);
    primary.extend(w.client_take_lines(c.primary));
    standby.extend(w.client_take_lines(c.standby));
    bob.extend(w.client_take_lines(c.bob));
    r.splits = splits_since(&w, since).len();
    eprintln!("{what}: {r:?}");
    assert_converged(&w, &what);
    assert_safe(&w, &mut o, &what);
    assert_bounded(&r.peaks, &what);
    assert!(
        quit_or_join(&bob, "alice").is_empty(),
        "{what}: {:?}",
        quit_or_join(&bob, "alice")
    );
    let alices: Vec<_> = w
        .snapshot("h1")
        .expect("alive")
        .state
        .users
        .values()
        .filter(|u| u.nick == "alice")
        .map(|u| (u.owner, u.generation))
        .collect();
    assert_eq!(alices.len(), 1, "{what}: {alices:?}");
    for (who, lines) in [("primary", &primary), ("standby", &standby)] {
        let got = counts(lines, "#h", "b");
        assert!(
            got.values().all(|c| *c == 1),
            "{what}: {who} got duplicates: {got:?}"
        );
    }
    if target == "l1" {
        let budget = {
            let cfg = config("h1");
            cfg.reachability_timeout_ms + cfg.partition_settle_ms + 1_500
        };
        let promoted = r
            .promoted_ms
            .unwrap_or_else(|| panic!("{what}: no takeover"));
        // Heavy loss lets some beacons through: l1 comes and goes, and the takeover waits for a cut that settles.
        if !matches!(a, Attack::Loss(_)) {
            assert!(promoted <= budget, "{what}: takeover after {promoted} ms");
        }
        assert_eq!(
            r.detached.as_ref().map(|d| d.1.as_str()),
            Some("ISOLATED"),
            "{what}"
        );
        assert_eq!(alices[0].0.server, ServerId(5), "{what}: owned by l2");
        // From the takeover on every one of bob's lines reached alice through l2, once.
        let got = counts(&standby, "#h", "b");
        let first = got.keys().next().copied().unwrap_or(0);
        let missing: Vec<u32> = (first..k).filter(|m| !got.contains_key(m)).collect();
        assert!(missing.is_empty(), "{what}: l2 missed {missing:?}");
        assert!(r.worst_ms < 1_000, "{what}: stalled {} ms", r.worst_ms);
        // The isolated primary never comes back.
        assert!(w.client_closed(c.primary).is_some(), "{what}");
    } else {
        assert!(
            r.promoted_ms.is_none() && r.detached.is_none(),
            "{what}: {r:?}"
        );
        assert_eq!(alices[0].0.server, ServerId(4), "{what}: owned by l1");
        let got = counts(&primary, "#h", "b");
        let missing: Vec<u32> = (0..k).filter(|m| !got.contains_key(m)).collect();
        assert!(missing.is_empty(), "{what}: l1 missed {missing:?}");
        assert!(r.worst_ms < 1_000, "{what}: stalled {} ms", r.worst_ms);
    }
    r
}

#[test]
fn hydra_under_minutes_long_attacks() {
    for seed in seed_range_capped(1) {
        for (target, a) in [
            ("l1", Attack::Blackhole),
            ("l1", Attack::Latency(60_000)),
            ("l1", Attack::Latency(30_000)),
            ("l1", Attack::Loss(40)),
            ("h2", Attack::Blackhole),
            ("h2", Attack::Loss(30)),
        ] {
            hydra_attack(seed, target, a, 3);
        }
    }
}

// ---- Resume ----

const RESUME_CAPS: &str =
    "undernet.org/resume undernet.org/hydra batch message-tags echo-message server-time sasl";
const HOLD_SECS: u64 = 30;

fn resume_world(seed: u64) -> World {
    world_with(
        seed,
        WorldOptions {
            resume: ResumeConfig {
                enabled: true,
                tls_only: false,
                hold_secs: HOLD_SECS,
                ..ResumeConfig::default()
            },
            ..WorldOptions::default()
        },
    )
}

/// alice (logged in, resumable, a Hydra session without standby) on l1 and bob on h1, both in `#r`; alice's
/// connection and resume token.
fn resume_clients(w: &mut World) -> (ConnId, String, ConnId) {
    let alice = login(w, "l1");
    send(w, alice, "NICK alice\r\nUSER alice 0 * :Alice\r\nCAP END");
    let bob = w.client_open("h1");
    send(w, bob, "NICK bob\r\nUSER bob 0 * :Bob");
    w.run_for_ms(300);
    send(w, alice, "JOIN #r");
    w.run_for_ms(300);
    send(w, bob, "JOIN #r\r\nTOPIC #r :before");
    w.run_for_ms(800);
    let lines = w.client_take_lines(alice);
    let token = lines
        .iter()
        .find_map(|l| Some(l.split_once(" RESUME TOKEN ")?.1.to_string()))
        .unwrap_or_else(|| panic!("no token: {lines:?}"));
    assert!(hydra_args(&lines, "SESSION").is_some(), "{lines:?}");
    w.client_take_lines(bob);
    (alice, token, bob)
}

/// A connection from alice's address to `node` with the resume caps, logged in as alice (negotiation still open).
fn login(w: &mut World, node: &str) -> ConnId {
    let c = w.client_open_with(node, Some(IP), true);
    let plain = BASE64.encode("\0alice\0alice-secret");
    send(
        w,
        c,
        &format!(
            "CAP LS 302\r\nCAP REQ :{RESUME_CAPS}\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE {plain}"
        ),
    );
    w.run_for_ms(50);
    c
}

/// A resume attempt on `node` from alice's address with `token`; the connection and its lines after `ms`.
fn resume_on(
    w: &mut World,
    o: &mut SafetyOracle,
    node: &str,
    token: &str,
    ms: u64,
) -> (ConnId, Vec<String>) {
    let c = login(w, node);
    send(
        w,
        c,
        &format!("NICK backup\r\nUSER b 0 * :b\r\nRESUME {token}\r\nCAP END"),
    );
    observe_for(w, o, ms);
    let lines = take(w, c);
    (c, lines)
}

/// The batch rules of a Hydra resume: everything after `RESUME SUCCESS` sits in one `draft/resume-0.6` batch, and
/// `HYDRA SESSION` is the very first line after its end.
fn assert_resume_batch(lines: &[String], what: &str) {
    let open = lines
        .iter()
        .position(|l| l.contains(" BATCH +") && l.contains("draft/resume-0.6"))
        .unwrap_or_else(|| panic!("{what}: no resume batch: {lines:?}"));
    let reference = untagged(&lines[open])
        .split_whitespace()
        .nth(2)
        .and_then(|r| r.strip_prefix('+'))
        .expect("a batch reference")
        .to_string();
    let close = lines
        .iter()
        .position(|l| untagged(l).ends_with(&format!(" BATCH -{reference}")))
        .unwrap_or_else(|| panic!("{what}: batch never closed: {lines:?}"));
    assert!(
        lines[close + 1..]
            .first()
            .is_some_and(|l| l.contains(" HYDRA SESSION ")),
        "{what}: HYDRA SESSION is not first after the batch: {:?}",
        &lines[close..]
    );
    assert!(
        lines[open..close]
            .iter()
            .any(|l| untagged(l).contains(" JOIN #r") || l.contains(" JOIN :#r")),
        "{what}: no JOIN in the replay: {lines:?}"
    );
}

#[derive(Debug, Default)]
struct ResumeReport {
    /// Attempts until `RESUME SUCCESS` (the client retries a refusal after a second).
    attempts: u32,
    /// Refusals seen before success.
    refusals: Vec<String>,
    /// Delivery latency (ms) of bob's first line after the resume.
    first_line_ms: u64,
    /// How long l1 and l2 both counted as the session's owner (ms).
    dual_owner_ms: u64,
}

/// Resume under lag profile `p`: alice's connection on l1 drops and she reconnects to l2 after `after_ms` (a client
/// reconnecting at once may reach a server that has not yet heard of the hold, and is refused: it retries every
/// second). Once `RESUME SUCCESS` comes: the replay is in its batch with `HYDRA SESSION` first after it, bob saw no
/// QUIT or JOIN, bob's later lines reach alice exactly once, and every node converges on alice at generation 1,
/// owned by l2.
fn resume_under(seed: u64, p: Profile, after_ms: u64, old_open: bool) -> ResumeReport {
    let what =
        format!("resume {p:?} after {after_ms} ms, old connection open {old_open}, seed {seed}");
    let mut w = resume_world(seed);
    let (alice, token, bob) = resume_clients(&mut w);
    let mut o = SafetyOracle::new();
    let mut t = 0;
    run_profile(&mut w, &mut o, p, &mut t, 3_000, "l1", "h2", |_, _| {});
    if !old_open {
        w.client_close(alice);
    }
    run_profile(&mut w, &mut o, p, &mut t, after_ms, "l1", "h2", |_, _| {});
    let mut r = ResumeReport::default();
    let mut bob_lines = Vec::new();
    let (c2, lines) = loop {
        r.attempts += 1;
        let (c, lines) = resume_on(&mut w, &mut o, "l2", &token, 1_000);
        apply(&mut w, p, t, "l1", "h2");
        t += 1_000;
        if lines.iter().any(|l| l.contains("RESUME SUCCESS alice")) {
            break (c, lines);
        }
        r.refusals.extend(
            lines
                .iter()
                .filter(|l| l.contains("FAIL RESUME") || l.contains("ERROR"))
                .cloned(),
        );
        assert!(
            r.attempts < 20,
            "{what}: never resumed: {lines:?} {:?}",
            r.refusals
        );
        w.client_close(c);
    };
    assert_resume_batch(&lines, &what);
    let n = 10;
    let mut got = Vec::new();
    let mut first = None;
    let start = t;
    run_profile(&mut w, &mut o, p, &mut t, 15_000, "l1", "h2", |w, t| {
        if (t - start).is_multiple_of(1_000) && (t - start) / 1_000 <= u64::from(n) {
            let k = (t - start) / 1_000 - 1;
            if k < u64::from(n) {
                send(w, bob, &format!("PRIVMSG #r :r{k}"));
            }
        }
        let lines = take(w, c2);
        if first.is_none() && !counts(&lines, "#r", "r").is_empty() {
            first = Some(t - start - 1_000);
        }
        got.extend(lines);
        bob_lines.extend(take(w, bob));
    });
    r.first_line_ms = first.unwrap_or(u64::MAX);
    w.clear_impairments();
    observe_for(&mut w, &mut o, 10_000);
    got.extend(take(&mut w, c2));
    bob_lines.extend(take(&mut w, bob));
    assert_exactly_once(&counts(&got, "#r", "r"), n, &what);
    assert!(
        quit_or_join(&bob_lines, "alice").is_empty(),
        "{what}: {:?}",
        quit_or_join(&bob_lines, "alice")
    );
    assert_converged(&w, &what);
    let st = w.snapshot("h1").expect("alive").state;
    let alices: Vec<_> = st.users.values().filter(|u| u.nick == "alice").collect();
    assert_eq!(alices.len(), 1, "{what}");
    assert_eq!(alices[0].owner.server, ServerId(5), "{what}: owned by l2");
    assert_eq!(alices[0].generation.0, 1, "{what}");
    assert!(w.client_closed(c2).is_none(), "{what}");
    o.finish(w.now().mono_ns);
    r.dual_owner_ms = o
        .overlaps()
        .iter()
        .map(|x| {
            x.a.end_ns
                .min(x.b.end_ns)
                .saturating_sub(x.a.start_ns.max(x.b.start_ns))
                / MS
        })
        .sum();
    eprintln!("{what}: {r:?}");
    if old_open {
        // A `RESUME` takes a session from wherever it is, also while its old connection is still open (the client
        // lost it, the server has not noticed): until the old server applies the take that connection stays the
        // primary there, and a session without an acknowledged standby needs no lease. So both servers accept its
        // commands for about the one-way delay; then the old connection is closed without a QUIT (a Hydra
        // session's primary is detached as `REPLACED`).
        assert!(r.dual_owner_ms < 5_000, "{what}: {r:?}");
        assert!(
            w.client_closed(alice)
                .is_some_and(|why| why.contains("REPLACED")),
            "{what}: {:?}",
            w.client_closed(alice)
        );
    } else {
        assert_safe(&w, &mut o, &what);
    }
    r
}

#[test]
fn resume_under_lag_profiles_a_to_d() {
    for seed in seed_range_capped(2) {
        for p in PROFILES {
            for after in [0, 5_000] {
                resume_under(seed, p, after, false);
                resume_under(seed, p, after, true);
            }
        }
    }
}

/// Regression: under profile D a link drop sends the first line of bob's stream round a longer path, and the second
/// line, over a link that came back meanwhile, reaches l2 first. l2 had never heard from h1 before, so the first line
/// must still be accepted and delivered before the second rather than dropped as a duplicate.
#[test]
fn resume_under_lag_first_message_overtaken() {
    for &seed in FIRST_MESSAGE_OVERTAKEN_SEEDS {
        resume_under(seed, Profile::D, 0, true);
    }
}

/// Seeds of `resume_under_lag_profiles_a_to_d` (profile D, resume at once, old connection open) whose first line is
/// overtaken on the way to l2.
const FIRST_MESSAGE_OVERTAKEN_SEEDS: &[u64] = &[27];

/// What alice does while l1 (her server) is black-holed for minutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WhileCut {
    /// Her connection to l1 stays open (she does not notice).
    Stays,
    /// Her connection drops and she never comes back.
    Gone,
    /// Her connection drops and she resumes on l2.
    ResumesOnL2,
}

/// Resume under a three-minute black hole of l1, alice's server. The rest partitions l1 off and holds alice as an
/// orphan (bob on h1 sees no QUIT), which expires after the hold with the split reason unless she resumes on l2.
/// After the attack: with her connection still open on l1 she rejoins (a netjoin); gone, nobody holds her anywhere
/// (l1's own hold expired too: no zombie); resumed, exactly one alice, owned by l2, and l1's stale copy is not
/// brought back. Every node converges.
fn resume_attack(seed: u64, mode: WhileCut) {
    let what = format!("resume attack {mode:?} seed {seed}");
    let mut w = resume_world(seed);
    let (alice, token, bob) = resume_clients(&mut w);
    let mut o = SafetyOracle::new();
    attack_start(&mut w, "l1", Attack::Blackhole);
    if mode != WhileCut::Stays {
        w.client_close(alice);
    }
    let cfg = config("h1");
    observe_for(
        &mut w,
        &mut o,
        cfg.reachability_timeout_ms + cfg.partition_settle_ms + 2_000,
    );
    let mut bob_lines = take(&mut w, bob);
    assert!(
        quit_or_join(&bob_lines, "alice").is_empty(),
        "{what}: {bob_lines:?}"
    );
    let mut resumed = None;
    if mode == WhileCut::ResumesOnL2 {
        let (c, lines) = resume_on(&mut w, &mut o, "l2", &token, 1_000);
        assert!(
            lines.iter().any(|l| l.contains("RESUME SUCCESS alice")),
            "{what}: {lines:?}"
        );
        assert_resume_batch(&lines, &what);
        resumed = Some(c);
    }
    let mut peaks = Peaks::default();
    for _ in 0..36 {
        observe_for(&mut w, &mut o, 5_000);
        bob_lines.extend(take(&mut w, bob));
        if mode == WhileCut::Stays {
            take(&mut w, alice);
        }
        if let Some(c) = resumed {
            take(&mut w, c);
        }
        peaks.sample(&w);
    }
    let quits = quit_or_join(&bob_lines, "alice").len();
    match mode {
        WhileCut::ResumesOnL2 => assert_eq!(quits, 0, "{what}: {bob_lines:?}"),
        _ => assert!(
            bob_lines
                .iter()
                .any(|l| untagged(l).starts_with(":alice!") && l.ends_with("QUIT :*.net *.split")),
            "{what}: the orphan never expired: {bob_lines:?}"
        ),
    }
    attack_end(&mut w, "l1");
    recover(&mut w, &mut o, 60_000);
    bob_lines.extend(take(&mut w, bob));
    if mode == WhileCut::Stays {
        take(&mut w, alice);
    }
    if let Some(c) = resumed {
        take(&mut w, c);
    }
    assert_converged(&w, &what);
    assert_bounded(&peaks, &what);
    let st = w.snapshot("h1").expect("alive").state;
    let alices: Vec<_> = st.users.values().filter(|u| u.nick == "alice").collect();
    eprintln!(
        "{what}: alice after the attack {:?}, bob saw {:?}, {peaks:?}",
        alices
            .iter()
            .map(|u| (u.owner.server.0, u.generation.0))
            .collect::<Vec<_>>(),
        quit_or_join(&bob_lines, "alice")
    );
    match mode {
        WhileCut::Stays => {
            assert_eq!(alices.len(), 1, "{what}");
            assert_eq!(alices[0].owner.server, ServerId(4), "{what}");
            assert!(w.client_closed(alice).is_none(), "{what}");
        }
        WhileCut::Gone => assert!(alices.is_empty(), "{what}: zombie {alices:?}"),
        WhileCut::ResumesOnL2 => {
            assert_eq!(alices.len(), 1, "{what}");
            assert_eq!(alices[0].owner.server, ServerId(5), "{what}");
            assert!(
                quit_or_join(&bob_lines, "alice").is_empty(),
                "{what}: {bob_lines:?}"
            );
            assert!(
                resumed.is_some_and(|c| w.client_closed(c).is_none()),
                "{what}"
            );
        }
    }
    assert_safe(&w, &mut o, &what);
}

#[test]
fn resume_under_a_minutes_long_attack() {
    for seed in seed_range_capped(2) {
        for mode in [WhileCut::Stays, WhileCut::Gone, WhileCut::ResumesOnL2] {
            resume_attack(seed, mode);
        }
    }
}
