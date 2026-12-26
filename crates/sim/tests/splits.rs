//! Splits in the simulator (split-semantics.md §7): seeded 2-way, 3-way, nested and asymmetric
//! partitions with client traffic on every side, then the heal. After the heal every node holds the same state,
//! and that state is what IRCu makes of the sides at the merge (per channel: the older `created` wins, ops only
//! from the winning instance, Net Riders kicked; nick collisions KILL), computed here independently from the side
//! states just before the heal. Each run is repeated and must give the same trace hash.
//!
//! The long split: one side partitioned for 10^7 virtual ms with steady traffic on both sides. Neither side holds
//! the other's split-era events (beyond the bounded foreign hold) nor archives them, each node's memory (log,
//! archive, pending, messages, held-aside events and side states) stays under one constant bound however long the
//! split and the uptime (each side's leader checkpoints, a final checkpoint prunes), and the heal moves
//! only the in-flight window plus O(state). A node restarted behind the prune horizon joins by snapshot.
//!
//! `SIM_SEEDS` sets the seeds per scenario (default [`DEFAULT_SEEDS`]); `SIM_SEED_BASE` the first.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use ircu3_core::event::{ChanFlag, ModeChange, Payload};
use ircu3_core::ids::{OriginId, ServerId, SessionId};
use ircu3_core::log::FOREIGN_HOLD_MAX;
use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::state::State;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_node::io::InjectOp;
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, network_config, seed_range_capped};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

/// Cases the IRCu check met, over every run of this test binary: (kills, Net Riders, newer instances deopped,
/// equal-TS unions).
static COVERAGE: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// Channels whose winning instances had different `created` stamps of the same second (rules version 2 only).
static SECOND_TIES: AtomicU64 = AtomicU64::new(0);

/// Seeds per scenario when `SIM_SEEDS` is unset.
const DEFAULT_SEEDS: u64 = 10;

/// Virtual time after a heal by which every node must have converged: 20 s, plus heal damping, which holds the heal
/// of a server cut off again and again for up to `ping_freq` per heal (two in a row at most here).
const HEAL_BUDGET_MS: u64 = 20_000 + 2 * ircu3_node::config::DEFAULT_PING_FREQ_MS;

const CHANNELS: [&str; 4] = ["#a", "#b", "#c", "#d"];
/// Nicks every side may claim: collisions at the merge.
const SHARED_NICKS: [&str; 4] = ["alice", "bob", "carol", "dave"];

fn names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("n{}", i + 1)).collect()
}

/// `n` fully meshed hubs n1..nN (ids 1..N), booted.
fn world(seed: u64, n: usize) -> World {
    world_cfg(seed, n, |_| {})
}

/// `world` with every node's config edited by `edit`.
fn world_cfg(seed: u64, n: usize, edit: impl Fn(&mut NodeConfig)) -> World {
    let members: Vec<(String, ServerId)> = names(n)
        .into_iter()
        .zip(1u32..)
        .map(|(name, id)| (name, ServerId(id)))
        .collect();
    let mut links = Vec::new();
    for a in 0..n {
        for b in a + 1..n {
            links.push((members[a].0.clone(), members[b].0.clone()));
        }
    }
    let net = network_config(&members, &links);
    let specs = members
        .iter()
        .map(|(name, id)| {
            let mut config = NodeConfig::with_defaults(name, *id, net.clone());
            // IRCu's outcome of a split: the Netsplit right after the Partition (`lag.rs` covers the stage 2 timer).
            config.netsplit_delay_ms = Some(0);
            edit(&mut config);
            SimNodeSpec {
                name: name.clone(),
                config,
            }
        })
        .collect();
    let mut w = World::new(seed, specs, links);
    w.run_for_ms(BOOT_MS + 4_000);
    w
}

/// Seeded client traffic: sessions per node, ops valid or not (apply decides, as for real clients).
struct Traffic {
    rng: ChaCha8Rng,
    next_session: u64,
}

impl Traffic {
    fn new(seed: u64) -> Traffic {
        Traffic {
            rng: ChaCha8Rng::seed_from_u64(seed ^ 0x5eed_5911),
            next_session: 1,
        }
    }

    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.rng.random_range(0..v.len())]
    }

    /// One op on `node`: a new user (often with a shared nick), or something a local user does.
    fn op(&mut self, w: &World, node: &str) -> InjectOp {
        let n = w.node(node).expect("alive");
        let me = n.origin().server;
        let state = n.state();
        let locals: Vec<SessionId> = state
            .users
            .iter()
            .filter(|(_, u)| u.owner.server == me)
            .map(|(s, _)| *s)
            .collect();
        let roll = self.rng.random_range(0..100);
        if locals.is_empty() || roll < 15 {
            let session = SessionId((u128::from(me.0) << 96) | u128::from(self.next_session));
            self.next_session += 1;
            let nick = if self.rng.random_range(0..3) == 0 {
                self.pick(&SHARED_NICKS).to_string()
            } else {
                format!("u{}x{}", me.0, self.next_session)
            };
            return InjectOp::Register {
                session,
                nick,
                ident: self.pick(&["id", "other"]).to_string(),
                host: self.pick(&["h1.example", "h2.example"]).to_string(),
                realname: "sim".into(),
                account: None,
                invisible: false,
            };
        }
        let session = *self.pick(&locals);
        let channel = self.pick(&CHANNELS).to_string();
        let key = || Some(String::from("k1"));
        match roll {
            15..=49 => InjectOp::Join {
                session,
                channel,
                key: key(),
            },
            50..=57 => InjectOp::Part {
                session,
                channel,
                reason: "bye".into(),
            },
            58..=67 => {
                let members: Vec<SessionId> = state
                    .channels
                    .get(&casefold_rfc1459(&channel))
                    .map(|c| c.members.keys().copied().collect())
                    .unwrap_or_default();
                let target = if members.is_empty() {
                    session
                } else {
                    *self.pick(&members)
                };
                let on = self.rng.random_range(0..3) > 0;
                InjectOp::Mode {
                    session,
                    channel,
                    changes: vec![ModeChange::Op { target, on }],
                }
            }
            68..=73 => InjectOp::Mode {
                session,
                channel,
                changes: vec![ModeChange::Flag {
                    flag: ChanFlag::InviteOnly,
                    on: self.rng.random_range(0..2) == 0,
                }],
            },
            74..=79 => {
                let k = self.pick(&[None, Some("k1"), Some("k2")]).map(String::from);
                InjectOp::Mode {
                    session,
                    channel,
                    changes: vec![ModeChange::Key(k)],
                }
            }
            80..=87 => InjectOp::Topic {
                session,
                channel,
                text: format!("t{}", self.rng.random_range(0..100)),
            },
            88..=95 => InjectOp::NickChange {
                session,
                nick: self.pick(&SHARED_NICKS).to_string(),
            },
            _ => InjectOp::Quit {
                session,
                reason: "bye".into(),
            },
        }
    }

    /// `ops` ops spread over `ms` of virtual time on random nodes of `nodes`.
    fn run(&mut self, w: &mut World, nodes: &[String], ops: usize, ms: u64) {
        let step = (ms / ops.max(1) as u64).max(1);
        for _ in 0..ops {
            let node = self.pick(nodes).clone();
            let op = self.op(w, &node);
            w.inject(&node, op).expect("known node");
            w.run_for_ms(self.rng.random_range(1..=step));
        }
    }
}

/// Runs until every node holds the same state, not stalled, for two polls in a row (or panics after the budget).
fn converge(w: &mut World, seed: u64, what: &str) -> State {
    let mut stable = 0;
    let mut waited = 0;
    loop {
        w.run_for_ms(1_000);
        waited += 1_000;
        w.assert_summaries_match();
        let hashes: BTreeSet<String> = w
            .node_names()
            .iter()
            .map(|n| w.snapshot(n).expect("alive").state_hash)
            .collect();
        let calm = w.node_names().iter().all(|n| {
            let node = w.node(n).expect("alive");
            !node.settling() && node.visible().len() == w.node_names().len()
        });
        if hashes.len() == 1 && calm {
            stable += 1;
            if stable == 2 {
                break;
            }
        } else {
            stable = 0;
        }
        assert!(
            waited <= HEAL_BUDGET_MS,
            "seed {seed} {what}: no convergence after {waited} ms: {hashes:?}"
        );
    }
    let first = &w.node_names()[0];
    let state = w.node(first).expect("alive").state().clone();
    for n in w.node_names() {
        let s = w.snapshot(&n).expect("alive");
        assert!(s.halted.is_none(), "seed {seed} {what}: {n} halted");
        assert!(!s.stalled, "seed {seed} {what}: {n} stalled");
        // A base conflict is a known rare race (docs/known-issues.md, "A folded base can conflict with a late
        // Partition"): allowed only when the node repaired it by rebuilding its own history, without adopting or
        // loading another node's state.
        let c = &s.counters;
        assert!(
            c.base_conflicts == 0
                || (c.history_rebuilds >= c.base_conflicts
                    && c.adoptions == 0
                    && c.snapshots_loaded == 0),
            "seed {seed} {what}: {n}: base_conflicts {} not repaired locally (history_rebuilds {}, adoptions {}, \
             snapshots_loaded {})",
            c.base_conflicts,
            c.history_rebuilds,
            c.adoptions,
            c.snapshots_loaded
        );
        assert_eq!(s.counters.resolution_drift, 0, "seed {seed} {what}: {n}");
        let failures = ircu3_sim::state_invariant_failures(&s.state);
        assert!(failures.is_empty(), "seed {seed} {what}: {n}: {failures:?}");
        // Apply checks a Partition against `state.side`, the Log against its branch side: they must agree (a
        // never-partitioned state may keep `None` under a checkpoint's side; it accepts every Partition).
        let node = w.node(&n).expect("alive");
        if let Some(side) = &s.state.side {
            assert_eq!(
                Some(side),
                node.branch_side(),
                "seed {seed} {what}: {n}: state.side and the branch side differ"
            );
        }
    }
    state
}

// ---- IRCu oracle ----

/// The address ircu2 compares in a nick collision (`m_nick.c` 416-417, `memcmp` of `cli_ip`): an IPv4 address and
/// its IPv4-mapped IPv6 form are the same; no address (or text that is none) is the all-zero address.
fn ircu_addr(ip: &str) -> std::net::Ipv6Addr {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) if !v4.is_unspecified() => v4.to_ipv6_mapped(),
        Ok(std::net::IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) if v4.is_unspecified() => std::net::Ipv6Addr::UNSPECIFIED,
            _ => v6,
        },
        _ => std::net::Ipv6Addr::UNSPECIFIED,
    }
}

/// What IRCu makes of the side states `sides` when they burst into each other (ircu2 `m_nick.c` 446-497,
/// `m_burst.c` 281-360), written independently of `core::merge` and checked against the merged state:
/// - users: the union; same casefolded nick on two sides with a different user name (case-insensitive) or IP: the
///   older nick TS (in seconds) survives; the same user name and IP: the newer survives; equal TS: both die;
/// - channels: the oldest `created` wins (from rules version 2 in whole seconds, as ircu2's channel TS: every
///   instance created in the oldest second wins, and the channel keeps the oldest stamp); members of newer instances are kicked as Net Riders if the winner is +i
///   or +k with another key, else kept without op (unless they were op in the winning instance at their fork);
///   ops of the winning instances stay; equal TS: the union of members.
fn check_ircu(seed: u64, what: &str, sides: &[State], merged: &State) {
    let ctx = format!("seed {seed} {what}");
    // Users and collisions.
    let mut by_nick: BTreeMap<String, Vec<(SessionId, &ircu3_core::state::User)>> = BTreeMap::new();
    for s in sides {
        for (sid, u) in &s.users {
            by_nick
                .entry(casefold_rfc1459(&u.nick))
                .or_default()
                .push((*sid, u));
        }
    }
    let mut killed: BTreeSet<SessionId> = BTreeSet::new();
    for holders in by_nick.values() {
        for (i, (a, ua)) in holders.iter().enumerate() {
            for (b, ub) in &holders[i + 1..] {
                if a == b {
                    continue;
                }
                let same = casefold_rfc1459(&ua.ident) == casefold_rfc1459(&ub.ident)
                    && ircu_addr(&ua.ip) == ircu_addr(&ub.ip);
                use std::cmp::Ordering::*;
                let ts = |u: &ircu3_core::state::User| u.nick_ts.wall_ms / 1000;
                match (ts(ua).cmp(&ts(ub)), same) {
                    (Equal, _) => {
                        killed.insert(*a);
                        killed.insert(*b);
                    }
                    (Less, false) | (Greater, true) => {
                        killed.insert(*b);
                    }
                    (Greater, false) | (Less, true) => {
                        killed.insert(*a);
                    }
                }
            }
        }
    }
    let expected_users: BTreeSet<SessionId> = sides
        .iter()
        .flat_map(|s| s.users.keys().copied())
        .filter(|s| !killed.contains(s))
        .collect();
    let users: BTreeSet<SessionId> = merged.users.keys().copied().collect();
    assert_eq!(users, expected_users, "{ctx}: users (killed {killed:?})");
    COVERAGE[0].fetch_add(killed.len() as u64, Relaxed);
    for s in &expected_users {
        let nick = sides
            .iter()
            .find_map(|st| st.users.get(s))
            .map(|u| u.nick.clone());
        assert_eq!(
            merged.users.get(s).map(|u| u.nick.clone()),
            nick,
            "{ctx}: nick of {s}"
        );
    }

    // Channels.
    let keys: BTreeSet<&String> = sides.iter().flat_map(|s| s.channels.keys()).collect();
    for key in keys {
        let instances: Vec<(&State, &ircu3_core::state::Channel)> = sides
            .iter()
            .filter_map(|s| s.channels.get(key).map(|c| (s, c)))
            .collect();
        let created = instances.iter().map(|(_, c)| c.created).min().expect("one");
        let wins = |c: ircu3_core::hlc::Stamp| {
            if merged.rules_version >= 2 {
                c.wall_ms / 1000 == created.wall_ms / 1000
            } else {
                c == created
            }
        };
        let winners: Vec<&(&State, &ircu3_core::state::Channel)> =
            instances.iter().filter(|(_, c)| wins(c.created)).collect();
        let mut members: BTreeMap<SessionId, bool> = BTreeMap::new();
        let mut riders: BTreeSet<SessionId> = BTreeSet::new();
        for (_, c) in &winners {
            for (sid, m) in &c.members {
                if !killed.contains(sid) {
                    let op = members.entry(*sid).or_insert(false);
                    *op |= m.op;
                }
            }
        }
        // The winning modes: a single winner's own; equal-TS winners combine three-way against their fork base
        // (checked by the core merge tables), so then the merged channel's modes decide the Net Riders.
        let single = winners.len() == 1;
        let w_modes = match merged.channels.get(key) {
            Some(c) if !single => &c.modes,
            _ => &winners[0].1.modes,
        };
        for (side, c) in instances.iter().filter(|(_, c)| !wins(c.created)) {
            let net_ride = w_modes.invite_only
                || w_modes
                    .key
                    .as_ref()
                    .is_some_and(|k| c.modes.key.as_ref() != Some(k));
            for sid in c.members.keys() {
                if killed.contains(sid) || members.contains_key(sid) {
                    continue;
                }
                if net_ride {
                    riders.insert(*sid);
                    continue;
                }
                let fork_op = side.fork_base.iter().rev().any(|b| {
                    b.channels
                        .get(key)
                        .is_some_and(|base| wins(base.created) && base.ops.contains(sid))
                });
                members.insert(*sid, fork_op);
            }
        }
        let got = merged.channels.get(key);
        if members.is_empty() && riders.is_empty() {
            assert!(got.is_none(), "{ctx}: {key} should be gone");
            continue;
        }
        let Some(got) = got else {
            // Every member a rider or killed: IRCu keeps nobody either.
            assert!(
                members.is_empty(),
                "{ctx}: {key} missing, expected members {members:?}"
            );
            continue;
        };
        assert_eq!(got.created, created, "{ctx}: {key} created = oldest");
        COVERAGE[1].fetch_add(riders.len() as u64, Relaxed);
        if instances.len() > winners.len() {
            COVERAGE[2].fetch_add(1, Relaxed);
        }
        if !single {
            COVERAGE[3].fetch_add(1, Relaxed);
        }
        if winners.iter().any(|(_, c)| c.created != created) {
            SECOND_TIES.fetch_add(1, Relaxed);
        }
        if single {
            let got_members: BTreeMap<SessionId, bool> =
                got.members.iter().map(|(s, m)| (*s, m.op)).collect();
            assert_eq!(
                got_members, members,
                "{ctx}: {key} members/ops (riders {riders:?})"
            );
            assert_eq!(
                &got.modes, w_modes,
                "{ctx}: {key} modes of the winning instance"
            );
        } else {
            // Equal TS: the union of members; nobody gains op that no instance gave.
            let got_members: BTreeSet<SessionId> = got.members.keys().copied().collect();
            let want: BTreeSet<SessionId> = members.keys().copied().collect();
            assert_eq!(got_members, want, "{ctx}: {key} members (equal TS union)");
            for (sid, m) in &got.members {
                assert!(
                    !m.op || members[sid],
                    "{ctx}: {key}: {sid} op without being op in a winning instance"
                );
            }
        }
    }
}

// ---- Scenarios ----

/// One branch per group: before the split some traffic everywhere, then traffic on every group while split,
/// quiet, the side states, the heal, convergence and the IRCu check. Returns the trace hash.
/// On rules 1 (`two_way_split_on_rules_2_heals_to_the_ircu_outcome` covers rules 2).
fn split_and_heal(seed: u64, n: usize, groups: &[Vec<usize>], what: &str) -> [u8; 32] {
    split_and_heal_at(seed, n, groups, what, ircu3_core::rules::INITIAL_RULES)
}

/// [`split_and_heal`] with every node advertising rules version `rules`, which the network runs.
fn split_and_heal_at(
    seed: u64,
    n: usize,
    groups: &[Vec<usize>],
    what: &str,
    rules: u16,
) -> [u8; 32] {
    let mut w = world_cfg(seed, n, |c| {
        c.allow_unreleased_rules = rules > ircu3_core::rules::SUPPORTED_MAX_RULES;
        c.max_rules_version = rules;
    });
    let all = names(n);
    let mut traffic = Traffic::new(seed);
    traffic.run(&mut w, &all, 12, 2_000);
    w.run_for_ms(1_000);
    let group_names: Vec<Vec<String>> = groups
        .iter()
        .map(|g| g.iter().map(|&i| all[i].clone()).collect())
        .collect();
    w.partition(&group_names);
    traffic.run(&mut w, &all, 30, 8_000);
    // Quiet: every side partitions (2 s reachability, 2 s settle) and settles.
    w.run_for_ms(8_000);
    let sides: Vec<State> = group_names
        .iter()
        .map(|g| {
            let n = w.node(&g[0]).expect("alive");
            assert!(
                n.branch().is_some(),
                "seed {seed} {what}: {} never partitioned",
                g[0]
            );
            for other in g {
                assert_eq!(
                    w.node(other).expect("alive").state().hash(),
                    n.state().hash(),
                    "seed {seed} {what}: side of {} not converged",
                    g[0]
                );
            }
            n.state().clone()
        })
        .collect();
    w.heal();
    let merged = converge(&mut w, seed, what);
    let merges: u64 = all
        .iter()
        .map(|n| w.snapshot(n).expect("alive").counters.merges_emitted)
        .sum();
    assert!(merges >= 1, "seed {seed} {what}: nobody merged");
    assert_eq!(
        merged.rules_version, rules,
        "seed {seed} {what}: rules version"
    );
    check_ircu(seed, what, &sides, &merged);
    w.trace_hash()
}

fn seeds() -> std::ops::Range<u64> {
    seed_range_capped(DEFAULT_SEEDS)
}

#[test]
fn two_way_split_heals_to_the_ircu_outcome() {
    for seed in seeds() {
        split_and_heal(seed, 4, &[vec![0, 1], vec![2, 3]], "2-way");
    }
    // Ten or more seeds meet every IRCu case at least once.
    let met: Vec<u64> = COVERAGE.iter().map(|c| c.load(Relaxed)).collect();
    eprintln!("ircu cases (kills, net riders, deopped newer instances, equal-TS unions): {met:?}");
    if seeds().count() >= 10 {
        assert!(met.iter().all(|&n| n > 0), "cases not met: {met:?}");
    }
}

/// The 2-way split on rules version 2, where the merge compares channel TS in whole seconds
/// (`rules::CHANNEL_TS_SECONDS_RULES`), checked against the oracle's rules-2 reading of IRCu.
#[test]
fn two_way_split_on_rules_2_heals_to_the_ircu_outcome() {
    let next = ircu3_core::rules::UNRELEASED_MAX_RULES;
    for seed in seeds() {
        split_and_heal_at(seed, 4, &[vec![0, 1], vec![2, 3]], "2-way rules 2", next);
    }
    let ties = SECOND_TIES.load(Relaxed);
    eprintln!("same-second ties of different stamps: {ties}");
    if seeds().count() >= 10 {
        assert!(ties > 0, "no channel tied on its second");
    }
}

#[test]
fn three_way_split_heals_in_one_merge() {
    for seed in seeds() {
        split_and_heal(seed, 4, &[vec![0, 1], vec![2], vec![3]], "3-way");
    }
}

#[test]
fn asymmetric_split_heals_to_the_ircu_outcome() {
    // One server alone against four.
    for seed in seeds() {
        split_and_heal(seed, 5, &[vec![2], vec![0, 1, 3, 4]], "asymmetric");
    }
}

#[test]
fn nested_split_heals_to_the_ircu_outcome() {
    for seed in seeds() {
        let what = "nested";
        let mut w = world(seed, 4);
        let all = names(4);
        let mut traffic = Traffic::new(seed);
        traffic.run(&mut w, &all, 10, 2_000);
        // {n1,n2,n3} | {n4}, then n3 splits off its side too.
        w.partition(&[all[..3].to_vec(), vec![all[3].clone()]]);
        traffic.run(&mut w, &all, 15, 6_000);
        w.run_for_ms(6_000);
        w.partition(&[
            all[..2].to_vec(),
            vec![all[2].clone()],
            vec![all[3].clone()],
        ]);
        traffic.run(&mut w, &all, 15, 6_000);
        w.run_for_ms(8_000);
        for name in &all {
            let n = w.node(name).expect("alive");
            assert!(n.branch_side().is_some(), "seed {seed}: {name}");
        }
        assert_eq!(
            w.node("n1").expect("alive").branch_side(),
            Some(&BTreeSet::from([ServerId(1), ServerId(2)]))
        );
        let sides: Vec<State> = ["n1", "n3", "n4"]
            .iter()
            .map(|n| w.node(n).expect("alive").state().clone())
            .collect();
        w.heal();
        let merged = converge(&mut w, seed, what);
        check_ircu(seed, what, &sides, &merged);
    }
}

#[test]
fn split_runs_are_deterministic() {
    for seed in seeds().take(3) {
        let a = split_and_heal(seed, 4, &[vec![0, 1], vec![2, 3]], "determinism");
        let b = split_and_heal(seed, 4, &[vec![0, 1], vec![2, 3]], "determinism");
        assert_eq!(a, b, "seed {seed}: trace hash differs between two runs");
    }
}

#[test]
fn split_twice_and_heal_twice() {
    for seed in seeds().take(3) {
        let what = "repeat";
        let mut w = world(seed, 4);
        let all = names(4);
        let mut traffic = Traffic::new(seed);
        for round in 0..2 {
            w.partition(&[all[..2].to_vec(), all[2..].to_vec()]);
            traffic.run(&mut w, &all, 20, 6_000);
            w.run_for_ms(6_000);
            w.heal();
            converge(&mut w, seed, &format!("{what} round {round}"));
        }
        // Each node applied both Merges.
        for n in &all {
            assert_eq!(
                w.snapshot(n).expect("alive").counters.merges_applied,
                2,
                "{n}"
            );
        }
    }
}

#[test]
fn random_partitions_and_heals_converge() {
    for seed in seeds() {
        random_partitions_and_heals(seed);
    }
}

/// The seed of `random_partitions_and_heals_converge` that hits the known base-conflict race
/// (docs/known-issues.md): n2 and n3 fold n4's events into their base before an older, undelivered Partition of n1
/// arrives at the heal, and repair it by rebuilding their history. Pinned so a change to it shows, on rules 1 (where
/// the seed was found: the `ActivateRules` of a network on rules 2 changes the run).
#[test]
fn random_partitions_seed_828_repairs_its_base_conflict_locally() {
    let w = random_partitions_and_heals_at(828, ircu3_core::rules::INITIAL_RULES);
    let s = w.snapshot("n2").expect("n2");
    assert_eq!(s.counters.base_conflicts, 1);
    assert!(s.counters.history_rebuilds >= 1);
}

/// One run of `random_partitions_and_heals_converge`: 2-5 rounds of random partitions with traffic, a heal, and
/// convergence.
fn random_partitions_and_heals(seed: u64) -> World {
    random_partitions_and_heals_at(seed, ircu3_core::rules::SUPPORTED_MAX_RULES)
}

/// [`random_partitions_and_heals`] with every node advertising rules up to `rules`.
fn random_partitions_and_heals_at(seed: u64, rules: u16) -> World {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0xf1a9);
    let n = rng.random_range(3..=5);
    let mut w = world_cfg(seed, n, |c| {
        c.allow_unreleased_rules = rules > ircu3_core::rules::SUPPORTED_MAX_RULES;
        c.max_rules_version = rules;
    });
    let all = names(n);
    let mut traffic = Traffic::new(seed);
    for _ in 0..rng.random_range(2..=5) {
        let groups = rng.random_range(1..=3);
        let mut parts: Vec<Vec<String>> = vec![Vec::new(); groups];
        for name in &all {
            parts[rng.random_range(0..groups)].push(name.clone());
        }
        parts.retain(|p| !p.is_empty());
        w.partition(&parts);
        let ms = rng.random_range(500..12_000);
        traffic.run(&mut w, &all, (ms / 400) as usize, ms);
    }
    w.heal();
    converge(&mut w, seed, "random partitions");
    w
}

// ---- Checkpoints and snapshot join ----

/// A node killed for good long enough to be partitioned away, then restarted behind the prune horizon: it joins
/// from the snapshot of a peer (its latest final checkpoint and what followed), the leader's next checkpoint takes it
/// back into the side, and the network converges.
#[test]
fn a_restarted_node_joins_from_the_latest_checkpoint() {
    for seed in seeds() {
        restarted_node_joins_from_the_latest_checkpoint(
            seed,
            ircu3_core::rules::SUPPORTED_MAX_RULES,
        );
    }
}

/// Regression (found by a `SIM_SEEDS=10000` sweep, on rules 1): the leader's growth checkpoint reached n4 while it
/// joined, ahead of the leader's event before it, and the snapshot n4 loaded was taken before both. Re-entry left the
/// checkpoint out behind that gap, no peer could send the gap again once the checkpoint was final, and n4, never taken
/// in, was stranded outside the side and adopted a snapshot. Re-entry now takes a Merge in behind a gap, as receipt
/// does.
#[test]
fn a_restarted_node_keeps_the_growth_checkpoint_it_got_while_joining() {
    restarted_node_joins_from_the_latest_checkpoint(
        1_798_174_852,
        ircu3_core::rules::INITIAL_RULES,
    );
}

/// [`a_restarted_node_joins_from_the_latest_checkpoint`] for one seed, every node advertising rules up to `rules`.
fn restarted_node_joins_from_the_latest_checkpoint(seed: u64, rules: u16) {
    let mut w = world_cfg(seed, 4, |c| {
        c.checkpoint_interval_ms = 10_000;
        c.allow_unreleased_rules = rules > ircu3_core::rules::SUPPORTED_MAX_RULES;
        c.max_rules_version = rules;
    });
    let all = names(4);
    let mut traffic = Traffic::new(seed);
    traffic.run(&mut w, &all, 20, 20_000);
    let cfg = w.node("n4").expect("alive").config().clone();
    w.kill("n4");
    let rest = all[..3].to_vec();
    traffic.run(&mut w, &rest, 30, 40_000);
    for n in &rest {
        let node = w.node(n).expect("alive");
        assert_eq!(
            node.branch_side().map(BTreeSet::len),
            Some(3),
            "seed {seed}: {n}"
        );
    }
    // Let the latest checkpoint settle; each of them pruned the history the restarted node would need.
    w.run_for_ms(5_000);
    for n in &rest {
        let c = w.snapshot(n).expect("alive").counters;
        assert!(c.merges_applied >= 2, "seed {seed}: {n}: {c:?}");
    }
    w.restart("n4", cfg);
    traffic.run(&mut w, &all, 20, 10_000);
    converge(&mut w, seed, "snapshot join");
    let s = w.snapshot("n4").expect("alive");
    assert_eq!(
        s.counters.snapshot_joins, 1,
        "seed {seed}: {:?}",
        s.counters
    );
    assert_eq!(
        (s.counters.adoptions, s.counters.snapshots_loaded),
        (0, 0),
        "seed {seed}: {:?}",
        s.counters
    );
    for n in &all {
        assert_eq!(
            w.node(n).expect("alive").branch_side().map(BTreeSet::len),
            Some(4),
            "seed {seed}: {n} not back to the whole side"
        );
    }
}

/// The live incident: after the growth checkpoint that took a snapshot-joined node back in, another
/// node dies. The leader's `Partition` without it must apply, not only take effect in the Log: the applied state's
/// side grew with the checkpoint (`state.side` = the branch side, the rejoined node no longer absent), so the new
/// side is a strict subset of it and the dead node's users go. Before, `state.side` kept the
/// leader's pre-growth side, apply ignored the Partition, and a Hydra session of the dead server was
/// never promoted.
#[test]
fn a_partition_after_a_growth_checkpoint_applies() {
    for seed in seeds() {
        let mut w = world_cfg(seed, 4, |c| c.checkpoint_interval_ms = 10_000);
        let all = names(4);
        let mut traffic = Traffic::new(seed);
        traffic.run(&mut w, &all, 20, 20_000);
        let cfg = w.node("n4").expect("alive").config().clone();
        w.kill("n4");
        let rest = all[..3].to_vec();
        traffic.run(&mut w, &rest, 30, 40_000);
        w.run_for_ms(5_000);
        w.restart("n4", cfg);
        traffic.run(&mut w, &all, 20, 10_000);
        converge(&mut w, seed, "snapshot join");
        let ids = |v: &[u32]| v.iter().map(|i| ServerId(*i)).collect::<BTreeSet<_>>();
        for n in &all {
            let s = w.node(n).expect("alive").state();
            assert_eq!(s.side, Some(ids(&[1, 2, 3, 4])), "seed {seed}: {n}");
        }
        // n3 dies; its users must go with the Partition.
        let n3 = |s: &State| {
            s.users
                .values()
                .filter(|u| u.owner.server == ServerId(3))
                .count()
        };
        w.inject(
            "n3",
            InjectOp::Register {
                session: SessionId(0x3333),
                nick: "zed".into(),
                ident: "id".into(),
                host: "h3.example".into(),
                realname: "sim".into(),
                account: None,
                invisible: false,
            },
        )
        .expect("known node");
        w.run_for_ms(1_000);
        assert!(n3(w.node("n1").expect("alive").state()) > 0, "seed {seed}");
        w.kill("n3");
        w.run_for_ms(10_000);
        for n in ["n1", "n2", "n4"] {
            let node = w.node(n).expect("alive");
            let s = node.state();
            assert_eq!(
                node.branch_side(),
                Some(&ids(&[1, 2, 4])),
                "seed {seed}: {n}"
            );
            assert_eq!(
                s.side,
                Some(ids(&[1, 2, 4])),
                "seed {seed}: {n}: not applied"
            );
            assert_eq!(n3(s), 0, "seed {seed}: {n}: n3's users stayed");
        }
    }
}

/// A second member lost while the branch is already partitioned (the campaign's `kill_*_then_owner_8s_*`): n4 dies
/// and is partitioned off; 8 s later n5, with a user, dies too. The branch {n1, n2, n3, n5} must partition again, to
/// {n1, n2, n3}, within the reachability timeout plus the settle time (plus tick granularity), measured from the
/// second death, and n5's user must go everywhere. A second loss is an ordinary Partition on the first one's branch.
#[test]
fn a_second_member_lost_after_a_partition_is_partitioned_off_in_time() {
    let ids = |v: &[u32]| v.iter().map(|i| ServerId(*i)).collect::<BTreeSet<_>>();
    for seed in seeds() {
        let mut w = world(seed, 5);
        let cfg = w.node("n1").expect("alive").config().clone();
        let budget = cfg.reachability_timeout_ms + cfg.partition_settle_ms + 1_000;
        w.inject(
            "n5",
            InjectOp::Register {
                session: SessionId(0x5555),
                nick: "zed".into(),
                ident: "id".into(),
                host: "h5.example".into(),
                realname: "sim".into(),
                account: None,
                invisible: false,
            },
        )
        .expect("known node");
        w.run_for_ms(1_000);
        let on_n5 = |s: &State| {
            s.users
                .values()
                .filter(|u| u.owner.server == ServerId(5))
                .count()
        };
        assert_eq!(
            on_n5(w.node("n1").expect("alive").state()),
            1,
            "seed {seed}"
        );
        w.kill("n4");
        w.run_for_ms(8_000);
        let first = ids(&[1, 2, 3, 5]);
        for n in ["n1", "n2", "n3", "n5"] {
            assert_eq!(
                w.node(n).expect("alive").branch_side(),
                Some(&first),
                "seed {seed}: {n} after the first loss"
            );
        }
        w.kill("n5");
        let rest = ids(&[1, 2, 3]);
        let mut after = None;
        for step in 1..=(budget + 3_000) / 100 {
            w.run_for_ms(100);
            if ["n1", "n2", "n3"]
                .iter()
                .all(|n| w.node(n).expect("alive").branch_side() == Some(&rest))
            {
                after = Some(step * 100);
                break;
            }
        }
        let after = after.unwrap_or_else(|| panic!("seed {seed}: no second Partition"));
        assert!(
            after <= budget,
            "seed {seed}: second Partition after {after} ms > {budget}"
        );
        for n in ["n1", "n2", "n3"] {
            let s = w.node(n).expect("alive").state();
            assert_eq!(s.side, Some(rest.clone()), "seed {seed}: {n}: not applied");
            assert_eq!(on_n5(s), 0, "seed {seed}: {n}: n5's user stayed");
        }
    }
}

// ---- Long split ----

/// The highest seq of every origin `node` holds, by origin.
fn held(w: &World, node: &str) -> BTreeMap<OriginId, u64> {
    w.snapshot(node).expect("alive").seq_vector
}

/// Everything a node holds that grows with traffic (`Node::footprint`).
fn held_total(w: &World, name: &str) -> u64 {
    let f = w.node(name).expect("alive").footprint();
    f.log_len + f.archive_len + f.pending + f.msgbuf + f.aside_len + f.blobs
}

/// Checkpoint interval of the long split: 50 steps of traffic.
const LONG_CHECKPOINT_MS: u64 = 1_000_000;
/// The constant memory bound of the long split: events (and side states) a node may hold at once. One checkpoint
/// interval of the test's traffic is about 100 events per side; the bound allows two plus slack, and holds from
/// the first check (10% into the split) to the last (10^7 ms), so it does not depend on the split's length.
const LONG_BOUND: u64 = 400;

#[test]
fn long_split_costs_nothing_for_the_far_side() {
    const SPLIT_MS: u64 = 10_000_000;
    const STEP_MS: u64 = 20_000;
    let seed = seeds().start;
    let mut w = world_cfg(seed, 4, |c| c.checkpoint_interval_ms = LONG_CHECKPOINT_MS);
    let all = names(4);
    let (a, b) = (all[..2].to_vec(), all[2..].to_vec());
    let mut traffic = Traffic::new(seed);
    traffic.run(&mut w, &all, 10, 2_000);
    w.run_for_ms(2_000);
    w.partition(&[a.clone(), b.clone()]);
    w.run_for_ms(8_000);
    let cut_a = held(&w, "n1");
    let cut_b = held(&w, "n3");
    let cut_total: u64 = cut_a.values().sum::<u64>().max(cut_b.values().sum());
    let mut elapsed = 0;
    let mut seq: u64 = 0;
    while elapsed < SPLIT_MS {
        // Steady traffic on both sides: a probe per side per step plus a client op.
        for side in [&a, &b] {
            seq += 1;
            w.inject(&side[0], InjectOp::Probe { value: seq })
                .expect("known");
            traffic.run(&mut w, side, 1, 10);
        }
        w.run_for_ms(STEP_MS);
        elapsed += STEP_MS;
        if elapsed % 1_000_000 == 0 {
            for (name, side) in all.iter().map(|n| (n, if a.contains(n) { &a } else { &b })) {
                let f = w.node(name).expect("alive").footprint();
                // Everything a node holds is bounded by its own side's traffic (events and messages created there
                // since boot).
                let own: BTreeSet<ServerId> = side
                    .iter()
                    .map(|s| w.node(s).expect("alive").origin().server)
                    .collect();
                let own_created = w
                    .created_events()
                    .iter()
                    .filter(|e| own.contains(&e.origin.server))
                    .count() as u64;
                let total = held_total(&w, name);
                assert!(
                    total <= own_created + cut_total,
                    "{name}: {f:?} above own traffic {own_created} + pre-split {cut_total}"
                );
                // Constant, whatever the split length and the uptime (own traffic keeps growing).
                assert!(
                    total <= LONG_BOUND,
                    "{name} at {elapsed} ms: {f:?} above the constant bound ({own_created} created)"
                );
                assert!(f.blobs <= 2, "{name}: {f:?}");
                assert!(f.aside_len <= FOREIGN_HOLD_MAX as u64, "{name}: {f:?}");
                // The far side sends nothing: nothing of it is held aside, pending or in the log beyond the cut.
                assert_eq!(f.aside_len, 0, "{name}: {f:?}");
                assert!(f.log_len < 200, "{name}: W stuck: {f:?}");
                assert!(f.pending < 10, "{name}: {f:?}");
            }
        }
    }
    // Each side's leader checkpointed all along, and every node pruned below the final ones.
    for (name, leader) in all.iter().map(|n| (n, n == "n1" || n == "n3")) {
        let s = w.snapshot(name).expect("alive");
        if leader {
            assert!(
                s.counters.checkpoints_emitted >= SPLIT_MS / LONG_CHECKPOINT_MS - 1,
                "{name}: {:?}",
                s.counters
            );
        }
        assert!(s.counters.merges_applied >= 5, "{name}: {:?}", s.counters);
    }
    // No archive (nor anything else) of the far side's split-era events.
    let tops_a = held(&w, "n1");
    let tops_b = held(&w, "n3");
    for (here, cut, far_tops, far) in [("n1", &cut_a, &tops_b, &b), ("n3", &cut_b, &tops_a, &a)] {
        let node = w.node(here).expect("alive");
        for (o, top) in far_tops {
            if !far.iter().any(|f| w.node(f).expect("alive").origin() == *o) {
                continue;
            }
            let from = cut.get(o).copied().unwrap_or(0) + 1;
            for s in from..=*top {
                assert!(!node.holds_event(*o, s), "{here} holds far {o:?}/{s}");
            }
        }
    }
    // Heal: only the in-flight window plus O(state) moves.
    for name in &all {
        w.take_inserted(name);
    }
    let created_before = w.created_events().len();
    w.heal();
    converge(&mut w, seed, "long split");
    let created_since = w.created_events().len() - created_before;
    for (here, far) in [("n1", &b), ("n3", &a)] {
        let far_servers: BTreeSet<ServerId> = far
            .iter()
            .map(|f| w.node(f).expect("alive").origin().server)
            .collect();
        let far_events = w
            .take_inserted(here)
            .into_iter()
            .filter(|e| far_servers.contains(&e.origin.server))
            .filter(|e| !matches!(e.payload, Payload::Merge { .. }))
            .count();
        assert!(
            far_events <= created_since + 10,
            "{here}: {far_events} far events after the heal, {created_since} created since"
        );
    }
}

// ---- Real IRC clients ----
//
// The scenarios above drive sessions through `InjectOp`s: their seeded ops include invalid ones (apply decides, as
// it would for a buggy or hostile peer) and they compare whole states against the oracle, which scripted clients
// cannot do as cheaply. What clients see of a split and its heal is checked here instead, with scripted IRC clients
// on the world's servers, line by line.

/// `n` fully meshed hubs n1..nN, with IRCu's head-in-sand defaults when `his`, on rules 1 (where a channel created
/// later in the same second loses at a heal, as the expected lines show).
fn irc_world(seed: u64, n: usize, his: bool) -> World {
    let members: Vec<(String, ServerId)> = names(n)
        .into_iter()
        .zip(1u32..)
        .map(|(name, id)| (name, ServerId(id)))
        .collect();
    let mut links = Vec::new();
    for a in 0..n {
        for b in a + 1..n {
            links.push((members[a].0.clone(), members[b].0.clone()));
        }
    }
    let net = network_config(&members, &links);
    let specs = members
        .iter()
        .map(|(name, id)| SimNodeSpec {
            name: name.clone(),
            config: NodeConfig {
                netsplit_delay_ms: Some(0),
                max_rules_version: ircu3_core::rules::INITIAL_RULES,
                ..NodeConfig::with_defaults(name, *id, net.clone())
            },
        })
        .collect();
    let options = WorldOptions {
        his,
        ..WorldOptions::default()
    };
    let mut w = World::with_options(seed, specs, links, options);
    w.run_for_ms(BOOT_MS + 4_000);
    w
}

/// The lines `conn` received since the last call, `PING`s answered and left out.
fn lines(w: &mut World, conn: ConnId) -> Vec<String> {
    let mut out = Vec::new();
    for l in w.client_take_lines(conn) {
        if let Some(token) = l.strip_prefix("PING ") {
            w.client_send(conn, format!("PONG {token}\r\n").as_bytes());
        } else {
            out.push(l);
        }
    }
    out
}

/// Sends `text` (one or more lines) from `conn` and lets the mesh carry it.
fn say(w: &mut World, conn: ConnId, text: &str) {
    w.client_send(conn, format!("{text}\r\n").as_bytes());
    w.run_for_ms(300);
}

/// A client registered on `node` as `nick`.
fn irc_client(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = w.client_open(node);
    say(w, conn, &format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}"));
    let got = lines(w, conn);
    assert!(got.iter().any(|l| l.contains(" 001 ")), "{nick}: {got:?}");
    conn
}

/// `nick!user@host` of `nick` as `seen` shows it (the source of one of its lines).
fn prefix_of(seen: &[String], nick: &str) -> String {
    seen.iter()
        .find_map(|l| {
            let src = l.strip_prefix(':')?.split(' ').next()?;
            src.starts_with(&format!("{nick}!"))
                .then(|| src.to_string())
        })
        .unwrap_or_else(|| panic!("no line from {nick} in {seen:?}"))
}

/// `seen` with each user's lines of one kind in `SessionId` order made order-free: the lines sorted by kind (`QUIT`,
/// `JOIN`, the rest) and each `MODE` line spelled out as one sorted `<source> <channel> <sign><letter> [param]` per
/// change, so lines that differ only in the order of users compare equal.
fn unordered(seen: &[String]) -> Vec<(u8, Vec<String>)> {
    let mut out: Vec<(u8, Vec<String>)> = Vec::new();
    for l in seen {
        let words: Vec<&str> = l.split(' ').collect();
        let kind = match words.get(1).copied() {
            Some("QUIT") => 0,
            Some("JOIN") => 1,
            Some("MODE") => 2,
            _ => 3,
        };
        if kind != 2 {
            out.push((kind, vec![l.clone()]));
            continue;
        }
        let (src, chan, modes) = (words[0], words[2], words[3]);
        let mut params = words[4..].iter();
        let mut sign = '+';
        let mut changes = Vec::new();
        for c in modes.chars() {
            if c == '+' || c == '-' {
                sign = c;
                continue;
            }
            let param = if matches!(c, 'o' | 'v' | 'b' | 'k') || (c == 'l' && sign == '+') {
                params.next().map_or(String::new(), |p| format!(" {p}"))
            } else {
                String::new()
            };
            changes.push(format!("{src} {chan} {sign}{c}{param}"));
        }
        changes.sort();
        out.push((2, changes));
    }
    // Merge every MODE change into one entry: how they split over lines is not the point.
    let mut modes: Vec<String> = out
        .iter()
        .filter(|(k, _)| *k == 2)
        .flat_map(|(_, c)| c.clone())
        .collect();
    modes.sort();
    out.retain(|(k, _)| *k != 2);
    if !modes.is_empty() {
        out.push((2, modes));
    }
    out.sort();
    out
}

/// Runs until every node holds one state and nothing settles (`converge`), then a little longer for the views.
fn settle(w: &mut World, seed: u64, what: &str) {
    converge(w, seed, what);
    w.run_for_ms(1_000);
}

#[test]
fn irc_clients_see_a_split_and_its_heal_as_on_irc_u() {
    for seed in seeds().take(3) {
        let mut w = irc_world(seed, 4, true);
        let his = "*.simnet";
        let alice = irc_client(&mut w, "n1", "alice");
        let bob = irc_client(&mut w, "n3", "bob");
        let dave = irc_client(&mut w, "n4", "dave");
        // #old: alice's (op), bob joins and is opped. #ride: dave's, invite-only.
        say(&mut w, alice, "JOIN #old");
        say(&mut w, bob, "JOIN #old");
        say(&mut w, alice, "MODE #old +o bob");
        say(&mut w, dave, "JOIN #ride\r\nMODE #ride +i");
        let seen_by_alice = lines(&mut w, alice);
        let seen_by_bob = lines(&mut w, bob);
        lines(&mut w, dave);
        let bob_p = prefix_of(&seen_by_alice, "bob");
        let alice_p = prefix_of(&seen_by_bob, "alice");

        // The split: each side sees the other's users quit once, before the Partition (visibility) and not again
        // when it removes them.
        w.partition(&[names(2), names(4)[2..].to_vec()]);
        w.run_for_ms(12_000);
        assert!(
            w.node("n1").expect("alive").branch().is_some(),
            "seed {seed}: n1 never partitioned"
        );
        assert_eq!(
            lines(&mut w, alice),
            vec![format!(":{bob_p} QUIT :*.net *.split")],
            "seed {seed}"
        );
        assert_eq!(
            lines(&mut w, bob),
            vec![format!(":{alice_p} QUIT :*.net *.split")],
            "seed {seed}"
        );
        assert!(lines(&mut w, dave).is_empty(), "seed {seed}");

        // During the split. #ride is gone on alice's side: she recreates it and gets op. #wipe: bob's instance
        // first (older), then alice's with a limit and a topic. Two franks: n4's first (older), then n2's.
        say(&mut w, alice, "JOIN #ride");
        assert_eq!(
            lines(&mut w, alice),
            vec![
                format!(":{alice_p} JOIN #ride"),
                ":n1.simnet 353 alice = #ride :@alice".to_string(),
                ":n1.simnet 366 alice #ride :End of /NAMES list.".to_string(),
            ],
            "seed {seed}: recreated with op"
        );
        say(&mut w, bob, "JOIN #wipe");
        say(
            &mut w,
            alice,
            "JOIN #wipe\r\nMODE #wipe +l 10\r\nTOPIC #wipe :mine",
        );
        let frank4 = irc_client(&mut w, "n4", "frank");
        // IRCu's nick TS is in seconds: in the same second both franks would be killed.
        w.run_for_ms(1_000);
        let frank2 = irc_client(&mut w, "n2", "frank");
        say(&mut w, frank2, "JOIN #old");
        let seen_by_alice = lines(&mut w, alice);
        let frank_p = prefix_of(&seen_by_alice, "frank");
        lines(&mut w, bob);
        lines(&mut w, frank2);

        // The heal: IRCu's netjoin as each client's server renders it.
        w.heal();
        settle(&mut w, seed, "irc clients");
        assert_eq!(
            lines(&mut w, alice),
            vec![
                // Alice rode into dave's +i #ride: kicked.
                format!(":{his} KICK #ride alice :Net Rider"),
                // n2's frank was newer: killed.
                format!(":{frank_p} QUIT :Killed ({his} (overruled by older nick))"),
                // #old (equal TS): bob is back, with his op.
                format!(":{bob_p} JOIN #old"),
                format!(":{his} MODE #old +o bob"),
                // #wipe: bob's older instance wins: alice's topic, op and limit go.
                format!(":{his} TOPIC #wipe :"),
                format!(":{bob_p} JOIN #wipe"),
                // ircu2 keeps `-l` with the flags, written before the parameter modes (`channel.c` 2161-2164).
                format!(":{his} MODE #wipe -lo+o alice bob"),
            ],
            "seed {seed}: alice"
        );
        assert!(
            w.client_burst_bytes(alice) > 0,
            "seed {seed}: the netjoin went out as a burst"
        );
        assert_eq!(
            lines(&mut w, frank2),
            vec![
                ":n2.simnet 436 frank frank :Nickname collision KILL".to_string(),
                format!(
                    // ircu2 names its own server (`&me`, m_nick.c 495), not the HIS name
                    "ERROR :Closing Link: frank by n2.simnet (Killed ({his} (overruled by older nick)))"
                ),
            ],
            "seed {seed}: the killed frank"
        );
        assert!(w.client_closed(frank2).is_some(), "seed {seed}");
        assert!(
            lines(&mut w, frank4).is_empty(),
            "seed {seed}: the surviving frank"
        );
        assert_eq!(
            lines(&mut w, bob),
            vec![
                format!(":{alice_p} JOIN #old"),
                format!(":{his} MODE #old +o alice"),
                format!(":{alice_p} JOIN #wipe"),
            ],
            "seed {seed}: bob"
        );
        assert!(lines(&mut w, dave).is_empty(), "seed {seed}: dave");
    }
}

#[test]
fn without_his_netsplit_a_split_quit_names_the_servers() {
    let mut w = irc_world(1, 4, false);
    let alice = irc_client(&mut w, "n1", "alice");
    let bob = irc_client(&mut w, "n3", "bob");
    say(&mut w, alice, "JOIN #c");
    say(&mut w, bob, "JOIN #c");
    say(&mut w, alice, "MODE #c +o bob");
    let bob_p = prefix_of(&lines(&mut w, alice), "bob");
    w.partition(&[names(2), names(4)[2..].to_vec()]);
    w.run_for_ms(12_000);
    assert_eq!(
        lines(&mut w, alice),
        vec![format!(":{bob_p} QUIT :n1.simnet n3.simnet")]
    );
    // After the heal the server, not the hidden name, sets the modes (HIS_MODEWHO off).
    w.heal();
    settle(&mut w, 1, "no his");
    assert_eq!(
        lines(&mut w, alice),
        vec![
            format!(":{bob_p} JOIN #c"),
            ":n1.simnet MODE #c +o bob".to_string(),
        ]
    );
}

#[test]
fn irc_clients_see_a_three_way_heal_as_one_netjoin() {
    for seed in seeds().take(3) {
        let mut w = irc_world(seed, 4, true);
        let his = "*.simnet";
        let alice = irc_client(&mut w, "n1", "alice");
        let bob = irc_client(&mut w, "n3", "bob");
        let carol = irc_client(&mut w, "n4", "carol");
        // A pre-split channel: alice op, bob op, carol voiced.
        say(&mut w, alice, "JOIN #c");
        say(&mut w, bob, "JOIN #c");
        say(&mut w, carol, "JOIN #c");
        say(&mut w, alice, "MODE #c +ov bob carol");
        let seen = lines(&mut w, alice);
        let (bob_p, carol_p) = (prefix_of(&seen, "bob"), prefix_of(&seen, "carol"));
        let alice_p = prefix_of(&lines(&mut w, bob), "alice");
        lines(&mut w, carol);
        // Three sides; two change something of their own while split.
        w.partition(&[names(2), vec!["n3".into()], vec!["n4".into()]]);
        w.run_for_ms(12_000);
        assert_eq!(
            unordered(&lines(&mut w, alice)),
            unordered(&[
                format!(":{bob_p} QUIT :*.net *.split"),
                format!(":{carol_p} QUIT :*.net *.split"),
            ]),
            "seed {seed}"
        );
        say(&mut w, bob, "MODE #c +m");
        say(&mut w, alice, "TOPIC #c :from alice");
        lines(&mut w, alice);
        lines(&mut w, bob);
        lines(&mut w, carol);
        w.heal();
        settle(&mut w, seed, "3-way irc clients");
        // One netjoin per client: the others come back with their status; bob's +m and alice's topic (one-sided
        // changes) survive the three-way merge.
        assert_eq!(
            unordered(&lines(&mut w, alice)),
            unordered(&[
                format!(":{bob_p} JOIN #c"),
                format!(":{carol_p} JOIN #c"),
                format!(":{his} MODE #c +ovm bob carol"),
            ]),
            "seed {seed}: alice"
        );
        assert_eq!(
            unordered(&lines(&mut w, bob)),
            unordered(&[
                format!(":{alice_p} JOIN #c"),
                format!(":{carol_p} JOIN #c"),
                format!(":{his} MODE #c +ov alice carol"),
                format!(":{his} TOPIC #c :from alice"),
            ]),
            "seed {seed}: bob"
        );
        assert_eq!(
            unordered(&lines(&mut w, carol)),
            unordered(&[
                format!(":{alice_p} JOIN #c"),
                format!(":{bob_p} JOIN #c"),
                format!(":{his} MODE #c +oom alice bob"),
                format!(":{his} TOPIC #c :from alice"),
            ]),
            "seed {seed}: carol"
        );
    }
}
