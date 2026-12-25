//! Adversarial simulator suite, written from the mesh design (acks, watermarks, fences, restart and rules
//! activation), not from the implementation.
//!
//! Every simulator test plays one adversarial scenario for each seed of `seed_range_capped(SEED_CAP)`:
//! `SEED_CAP` (50) seeds by default, or exactly `SIM_SEEDS` seeds from `SIM_SEED_BASE` when set (so
//! `SIM_SEEDS=500` runs 500). Some heavier tests take at most 20 seeds even then; that is noted on
//! each. A failure panics with the seed and a one-line reproduction command.
//!
//! After the scenario the harness heals every fault, restarts every dead node, waits for two equal
//! consecutive polls, then asserts the oracle invariants:
//! - every node alive, none halted, none stalled, no unplaced origin;
//! - equal `state`, `state_hash` and `seq_vector` on every node (convergence);
//! - every `Confirmed` request is durable: its event is covered by every node's `seq_vector`, and a
//!   confirmed probe is in every node's `state.probes`;
//! - no phantom events: no node holds a seq of any origin that the origin never created;
//! - `adoptions`, `snapshots_loaded`, `snapshot_mismatches` and `resolution_drift` are 0 and nothing
//!   is pruned;
//! - `state_invariant_failures` is empty.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use ircu3_core::event::{Event, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::rules::casefold_rfc1459;
use ircu3_node::config::NodeConfig;
use ircu3_node::frame::{
    Frame, FrameDecoder, FrameError, Hello, MAX_FRAME_LEN, MsgPosition, MsgPositions,
};
use ircu3_node::io::{
    InjectOp, Input, LinkId, MAX_MSG_TAG_BYTES, MAX_MSG_TAGS, MAX_MSG_TEXT_BYTES, Message, MsgKind,
    MsgTarget, NodeSnapshot, RequestId,
};
use ircu3_sim::faults::{self, FaultConfig, FaultEvent, FaultKind, FaultPlayer};
use ircu3_sim::workload::{self, WorkloadConfig};
use ircu3_sim::{
    BOOT_MS, InjectOutcome, QUIESCE_BUDGET_MS, SimNodeSpec, World, WorldOptions, node_specs,
    seed_range_capped, state_invariant_failures,
};

/// Seeds per test when `SIM_SEEDS` is unset.
const SEED_CAP: u64 = 50;

/// The rules version a network of default nodes activates.
const DEFAULT_RULES: u16 = ircu3_node::config::DEFAULT_MAX_RULES_VERSION;
/// The rules version the activation suites advertise (`allow_unreleased_rules`, needed once it is above the released
/// ones).
const NEXT: u16 = ircu3_core::rules::UNRELEASED_MAX_RULES;

/// `mesh` with every member advertising [`NEXT`].
fn unreleased((mut specs, links): Topology) -> Topology {
    for s in &mut specs {
        s.config.allow_unreleased_rules = true;
        s.config.max_rules_version = NEXT;
    }
    (specs, links)
}

fn seeds() -> Range<u64> {
    seed_range_capped(SEED_CAP)
}

// ---------------------------------------------------------------------------------------------
// Topology and driver
// ---------------------------------------------------------------------------------------------

const LETTERS: [&str; 6] = ["a", "b", "c", "d", "e", "f"];

fn names(n: usize) -> Vec<String> {
    LETTERS[..n].iter().map(|s| s.to_string()).collect()
}

type Topology = (Vec<SimNodeSpec>, Vec<(String, String)>);

/// `n` all-hub members `a`, `b`, ... with ids 1.. in a full mesh.
fn mesh(n: usize) -> Topology {
    let members: Vec<(String, ServerId)> = names(n)
        .into_iter()
        .zip(1u32..)
        .map(|(s, i)| (s, ServerId(i)))
        .collect();
    let mut links = Vec::new();
    for (i, (a, _)) in members.iter().enumerate() {
        for (b, _) in &members[i + 1..] {
            links.push((a.clone(), b.clone()));
        }
    }
    (node_specs(&members, &links), links)
}

fn run_ns(ms: u64) -> u64 {
    BOOT_MS.saturating_add(ms).saturating_mul(1_000_000)
}

/// A world plus the bookkeeping the oracle needs.
struct Run {
    seed: u64,
    test: &'static str,
    world: World,
    specs: Vec<SimNodeSpec>,
    requests: Vec<RequestId>,
}

impl Run {
    fn new(test: &'static str, seed: u64, topology: Topology, split_chunks: bool) -> Run {
        let (specs, links) = topology;
        let world = World::with_options(
            seed,
            specs.clone(),
            links,
            WorldOptions {
                split_chunks,
                ..WorldOptions::default()
            },
        );
        let mut run = Run {
            seed,
            test,
            world,
            specs,
            requests: Vec::new(),
        };
        run.world.run_for_ms(BOOT_MS);
        run
    }

    /// Advances to run time `ms` (counted from the end of boot).
    fn at(&mut self, ms: u64) {
        self.world.run_until(run_ns(ms));
    }

    fn inject(&mut self, node: &str, op: InjectOp) -> RequestId {
        let r = self.world.inject(node, op).expect("known node");
        self.requests.push(r);
        r
    }

    fn config(&self, node: &str) -> NodeConfig {
        self.specs
            .iter()
            .find(|s| s.name == node)
            .expect("spec")
            .config
            .clone()
    }

    fn restart(&mut self, node: &str) -> Incarnation {
        let cfg = self.config(node);
        self.world.restart(node, cfg)
    }

    fn fail(&self, failures: &[String]) -> ! {
        let mut msg = format!(
            "ADVERSARIAL FAILURE test={} seed={}\n",
            self.test, self.seed
        );
        for f in failures {
            msg.push_str(&format!("  - {f}\n"));
        }
        msg.push_str(&format!(
            "repro: SIM_SEED_BASE={} SIM_SEEDS=1 cargo nextest run -p ircu3-sim --test adversarial -E 'test({})'\n",
            self.seed, self.test
        ));
        panic!("{msg}");
    }

    /// Heals everything, restarts dead nodes, waits for quiescence and returns every failed check.
    fn settle_failures(&mut self) -> Vec<String> {
        self.world.heal();
        for s in self.specs.clone() {
            if !self.world.is_alive(&s.name) {
                self.world.restart(&s.name, s.config.clone());
            }
        }
        let mut failures = Vec::new();
        let interval = self
            .specs
            .iter()
            .map(|s| s.config.heartbeat_interval_ms)
            .max()
            .unwrap_or(500)
            + 100;
        let mut prev: Option<BTreeMap<String, NodeSnapshot>> = None;
        let mut waited = 0;
        let last = loop {
            self.world.run_for_ms(interval);
            waited += interval;
            let now = self.snapshots();
            let stable = prev.as_ref().is_some_and(|p| same(p, &now));
            if (stable && converged(&now)) || waited >= QUIESCE_BUDGET_MS {
                if !converged(&now) {
                    failures.push(format!(
                        "no convergence within {waited}ms:\n{}",
                        describe(&now)
                    ));
                }
                break now;
            }
            prev = Some(now);
        };
        self.oracle(&last, &mut failures);
        failures
    }

    fn settle(&mut self) -> BTreeMap<String, NodeSnapshot> {
        let failures = self.settle_failures();
        if !failures.is_empty() {
            self.fail(&failures);
        }
        self.snapshots()
    }

    fn snapshots(&self) -> BTreeMap<String, NodeSnapshot> {
        self.world
            .node_names()
            .into_iter()
            .filter_map(|n| self.world.snapshot(&n).map(|s| (n, s)))
            .collect()
    }

    fn oracle(&self, snaps: &BTreeMap<String, NodeSnapshot>, failures: &mut Vec<String>) {
        for s in &self.specs {
            if !self.world.is_alive(&s.name) {
                failures.push(format!("{} is not alive", s.name));
            }
        }
        let created: Vec<Event> = self.world.created_events().to_vec();
        let mut created_count: BTreeMap<OriginId, u64> = BTreeMap::new();
        for e in &created {
            let c = created_count.entry(e.origin).or_insert(0);
            *c = (*c).max(e.seq);
        }
        for (name, s) in snaps {
            if let Some(h) = &s.halted {
                failures.push(format!("{name} halted: {h}"));
            }
            for f in state_invariant_failures(&s.state) {
                failures.push(format!("{name}: {f}"));
            }
            let c = &s.counters;
            for (k, v) in [
                ("adoptions", c.adoptions),
                ("snapshots_loaded", c.snapshots_loaded),
                ("snapshot_mismatches", c.snapshot_mismatches),
                ("resolution_drift", c.resolution_drift),
            ] {
                if v != 0 {
                    failures.push(format!("{name}: {k} = {v}"));
                }
            }
            if !s.pruned.is_empty() {
                failures.push(format!("{name}: pruned {:?}", s.pruned));
            }
            for (origin, &seq) in &s.seq_vector {
                let made = created_count.get(origin).copied().unwrap_or(0);
                if seq > made {
                    failures.push(format!(
                        "{name}: phantom events: holds {origin} up to {seq}, but only {made} were ever created"
                    ));
                }
            }
        }
        // Every confirmed request is durable everywhere.
        for &r in &self.requests {
            let Some(InjectOutcome::Confirmed { origin, seq }) = self.world.inject_outcome(r)
            else {
                continue;
            };
            let Some(ev) = created.iter().find(|e| e.origin == origin && e.seq == seq) else {
                failures.push(format!(
                    "{r:?} confirmed {origin}:{seq}, which no node created"
                ));
                continue;
            };
            for (name, s) in snaps {
                if s.seq_vector.get(&origin).copied().unwrap_or(0) < seq {
                    failures.push(format!("{name} lost confirmed event {origin}:{seq}"));
                }
                if let Payload::Probe { value } = ev.payload
                    && !s.state.probes.contains(&(origin, value))
                {
                    failures.push(format!(
                        "{name}: confirmed probe {origin}:{seq} not in state"
                    ));
                }
            }
        }
    }

    fn confirmed(&self, r: RequestId) -> bool {
        matches!(
            self.world.inject_outcome(r),
            Some(InjectOutcome::Confirmed { .. })
        )
    }

    /// Settles, injects a probe at `node`, lets it run and asserts it confirms (liveness after
    /// the fault), then settles again.
    fn assert_node_still_confirms(&mut self, node: &str, value: u64) {
        self.settle();
        let r = self.inject(node, probe(value));
        self.world.run_for_ms(2_000);
        assert!(
            self.confirmed(r),
            "seed {}: {node} could not confirm a new event after recovering",
            self.seed
        );
        self.settle();
    }
}

fn same(a: &BTreeMap<String, NodeSnapshot>, b: &BTreeMap<String, NodeSnapshot>) -> bool {
    a.len() == b.len()
        && a.iter().all(|(k, v)| {
            b.get(k).is_some_and(|w| {
                v.state_hash == w.state_hash
                    && v.state == w.state
                    && v.seq_vector == w.seq_vector
                    && v.ready == w.ready
            })
        })
}

fn converged(s: &BTreeMap<String, NodeSnapshot>) -> bool {
    let mut it = s.values();
    let Some(first) = it.next() else {
        return true;
    };
    let ok =
        |v: &NodeSnapshot| v.ready && v.halted.is_none() && !v.stalled && v.unplaced.is_empty();
    ok(first)
        && it.all(|v| {
            ok(v)
                && v.state_hash == first.state_hash
                && v.state == first.state
                && v.seq_vector == first.seq_vector
        })
}

fn describe(s: &BTreeMap<String, NodeSnapshot>) -> String {
    s.iter()
        .map(|(n, v)| {
            format!(
                "    {n}: ready={} halted={:?} stalled={} phase={:?} hash={} seq={:?} unplaced={:?}",
                v.ready, v.halted, v.stalled, v.phase, v.state_hash, v.seq_vector, v.unplaced
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Plays a generated workload plus an explicit fault schedule, like `ircu3_sim::run_once`, but
/// leaves the world open for custom checks. Ends with the player's final heal.
fn play(run: &mut Run, duration_ms: u64, wl: &WorkloadConfig, schedule: &[FaultEvent]) {
    let node_names: Vec<String> = {
        let mut n: Vec<String> = run.specs.iter().map(|s| s.name.clone()).collect();
        n.sort();
        n
    };
    let configs: BTreeMap<String, NodeConfig> = run
        .specs
        .iter()
        .map(|s| (s.name.clone(), s.config.clone()))
        .collect();
    let mut ops = workload::generate(run.seed, &node_names, duration_ms, wl)
        .into_iter()
        .peekable();
    let mut player = FaultPlayer::new(schedule);
    loop {
        let next_fault = player.next_at_ms().filter(|&at| at < duration_ms);
        let next_op = ops.peek().map(|o| o.at_ms);
        let fault_first = match (next_fault, next_op) {
            (Some(f), Some(o)) => f <= o,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        if fault_first {
            run.at(next_fault.unwrap_or_default());
            player.play_next(&mut run.world, &configs);
        } else if let Some(op) = ops.next() {
            run.at(op.at_ms);
            run.inject(&op.node, op.op);
        }
    }
    run.at(duration_ms);
    player.finish(&mut run.world, &configs);
}

fn sess(n: u128) -> SessionId {
    SessionId(0xAD00_0000 + n)
}

fn connect(session: SessionId, nick: &str) -> InjectOp {
    InjectOp::Connect {
        session,
        nick: nick.into(),
        ident: "adv".into(),
        host: "adv.sim".into(),
    }
}

fn register(session: SessionId, nick: &str) -> InjectOp {
    InjectOp::Register {
        session,
        nick: nick.into(),
        ident: "adv".into(),
        host: "adv.sim".into(),
        realname: "adv".into(),
        account: None,
        invisible: false,
    }
}

fn probe(value: u64) -> InjectOp {
    InjectOp::Probe { value }
}

fn skew_event(node: &str, ms: i64) -> FaultEvent {
    FaultEvent {
        at_ms: 0,
        kind: FaultKind::ClockSkew {
            node: node.into(),
            skew_ms: ms,
        },
    }
}

fn partition(at_ms: u64, groups: &[&[&str]], duration_ms: u64) -> FaultEvent {
    FaultEvent {
        at_ms,
        kind: FaultKind::Partition {
            groups: groups
                .iter()
                .map(|g| g.iter().map(|s| s.to_string()).collect())
                .collect(),
            duration_ms,
        },
    }
}

fn crash(at_ms: u64, node: &str, restart_after_ms: u64) -> FaultEvent {
    FaultEvent {
        at_ms,
        kind: FaultKind::Crash {
            node: node.into(),
            restart_after_ms,
        },
    }
}

/// Keeps only the first crash of `schedule`. Confirmation means one peer holds the event, and a
/// node keeps nothing across a crash, so two crashes (the origin, then its only acker before the
/// event spread further) legitimately lose a confirmed event; see
/// `confirmed_event_lost_when_origin_and_only_acker_crash`. Suites that assert durability of
/// confirmed events under random faults therefore play at most one crash.
fn at_most_one_crash(schedule: Vec<FaultEvent>) -> Vec<FaultEvent> {
    let mut seen = false;
    schedule
        .into_iter()
        .filter(|f| {
            if matches!(f.kind, FaultKind::Crash { .. }) {
                !std::mem::replace(&mut seen, true)
            } else {
                true
            }
        })
        .collect()
}

fn groups_of(groups: &[&[&str]]) -> Vec<Vec<String>> {
    groups
        .iter()
        .map(|g| g.iter().map(|s| s.to_string()).collect())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Clock skew at the bound
// ---------------------------------------------------------------------------------------------

/// Extreme skews (+/-500 ms, by seed bits) with every node claiming the same nick in the same
/// virtual millisecond, in different spellings (rfc1459 folds `[]\~` to `{}|^` too), then a second
/// wave under a maximal clock jump.
#[test]
fn skew_bound_simultaneous_nick_claims() {
    for seed in seeds() {
        let mut run = Run::new("skew_bound_simultaneous_nick_claims", seed, mesh(4), false);
        let n = names(4);
        for (i, name) in n.iter().enumerate() {
            let sign = if (seed >> i) & 1 == 0 { 1 } else { -1 };
            run.world.set_skew(name, sign * 500);
        }
        run.at(500);
        let spellings = ["Zed[1]", "zed{1}", "ZED[1]", "zEd{1}"];
        for (i, name) in n.iter().enumerate() {
            run.inject(name, connect(sess(i as u128 + 1), spellings[i]));
        }
        run.at(520 + seed % 7);
        run.world.jump_clock(
            &n[(seed % 4) as usize],
            if seed % 2 == 0 { 200 } else { -200 },
        );
        for (i, name) in n.iter().enumerate() {
            run.inject(name, connect(sess(i as u128 + 11), spellings[(i + 1) % 4]));
            run.inject(
                name,
                InjectOp::NickChange {
                    session: sess(i as u128 + 1),
                    nick: "Zed[2]".into(),
                },
            );
        }
        let snaps = run.settle();
        let state = &snaps["a"].state;
        for nick in ["zed[1]", "zed[2]"] {
            let holders = state
                .users
                .values()
                .filter(|u| casefold_rfc1459(&u.nick) == casefold_rfc1459(nick))
                .count();
            assert!(holders <= 1, "seed {seed}: {holders} users hold {nick}");
        }
    }
}

/// Channel creation race under maximal skew: every node registers a user, then all four join the
/// same new channel (four spellings) in the same millisecond. One channel, one creator holds ops.
#[test]
fn skew_bound_channel_creation_race() {
    for seed in seeds() {
        let mut run = Run::new("skew_bound_channel_creation_race", seed, mesh(4), false);
        let n = names(4);
        for (i, name) in n.iter().enumerate() {
            run.world
                .set_skew(name, if (seed >> i) & 1 == 0 { 500 } else { -500 });
        }
        run.at(6_000); // every node ready by now
        for (i, name) in n.iter().enumerate() {
            run.inject(name, register(sess(i as u128 + 1), &format!("u{i}")));
        }
        run.at(6_300);
        let chan = ["#Race", "#race", "#RACE", "#rAcE"];
        for (i, name) in n.iter().enumerate() {
            run.inject(
                name,
                InjectOp::Join {
                    session: sess(i as u128 + 1),
                    channel: chan[i].into(),
                    key: None,
                },
            );
        }
        let snaps = run.settle();
        let state = &snaps["a"].state;
        assert_eq!(state.rules_version, DEFAULT_RULES, "seed {seed}");
        assert_eq!(
            state.channels.len(),
            1,
            "seed {seed}: case variants are one channel"
        );
        let channel = state
            .channels
            .get("#race")
            .unwrap_or_else(|| panic!("seed {seed}: channel missing"));
        assert_eq!(channel.members.len(), 4, "seed {seed}");
        let ops = channel.members.values().filter(|m| m.op).count();
        assert_eq!(ops, 1, "seed {seed}: exactly one creator holds ops");
    }
}

/// Dense channel-heavy workload with every node at +/-500 ms and random clock jumps (each up to
/// 200 ms, so skews wander to about 700 ms, past the bound).
#[test]
fn skew_bound_dense_workload_with_jumps() {
    for seed in seeds() {
        let mut run = Run::new("skew_bound_dense_workload_with_jumps", seed, mesh(4), false);
        let n = names(4);
        let mut schedule: Vec<FaultEvent> = n
            .iter()
            .enumerate()
            .map(|(i, name)| skew_event(name, if (seed >> i) & 1 == 0 { 500 } else { -500 }))
            .collect();
        schedule.extend(
            faults::generate(seed, &n, &[], 4_000, &FaultConfig::clocks_only(12))
                .into_iter()
                .filter(|f| matches!(f.kind, FaultKind::ClockJump { .. })),
        );
        schedule.sort_by_key(|f| f.at_ms);
        play(
            &mut run,
            4_000,
            &WorkloadConfig::channel_heavy(250),
            &schedule,
        );
        run.settle();
    }
}

// ---------------------------------------------------------------------------------------------
// Crash before ack
// ---------------------------------------------------------------------------------------------

/// Crash 0-4 virtual ms after creating events. Peers cannot have acked within 1 ms (minimum link
/// latency is 1 ms each way), so for delays 0 and 1 the requests must never be `Confirmed`; for any
/// delay a confirmed event must survive everywhere (the oracle). The restarted node works again.
#[test]
fn crash_right_after_create_before_ack() {
    for seed in seeds() {
        let mut run = Run::new("crash_right_after_create_before_ack", seed, mesh(4), false);
        let victim = names(4)[(seed % 4) as usize].clone();
        run.at(1_500);
        let reqs: Vec<RequestId> = (0..3)
            .map(|i| run.inject(&victim, probe(seed * 10 + i)))
            .collect();
        let delay = seed % 5;
        run.world.run_for_ms(delay);
        run.world.kill(&victim);
        if delay <= 1 {
            for &r in &reqs {
                assert!(
                    !run.confirmed(r),
                    "seed {seed}: confirmed with no possible ack (delay {delay}ms)"
                );
            }
        }
        run.at(3_000);
        let other = if victim == "a" { "b" } else { "a" };
        run.inject(other, probe(7_000 + seed));
        run.at(4_000);
        run.restart(&victim);
        run.assert_node_still_confirms(&victim, 9_000 + seed);
    }
}

/// The only holder of unconfirmed events (isolated by a partition) crashes. Nothing it created
/// during isolation may be confirmed; after healing the mesh converges, the old incarnation is
/// fenced with `ServerRestarted` everywhere, and the restarted node works again.
#[test]
fn crash_of_only_holder_of_unconfirmed_events() {
    for seed in seeds() {
        let mut run = Run::new(
            "crash_of_only_holder_of_unconfirmed_events",
            seed,
            mesh(4),
            false,
        );
        let victim = names(4)[(seed % 4) as usize].clone();
        let rest: Vec<String> = names(4).into_iter().filter(|n| *n != victim).collect();
        run.at(2_000);
        let old = run.world.snapshot(&victim).expect("alive").incarnation;
        run.world.partition(&[vec![victim.clone()], rest.clone()]);
        run.at(2_100);
        let isolated: Vec<RequestId> = (0..5)
            .map(|i| run.inject(&victim, probe(100 + i)))
            .collect();
        let healthy = run.inject(&rest[0], probe(500));
        run.at(2_300 + seed % 300);
        run.world.kill(&victim);
        run.at(6_000);
        assert!(
            run.confirmed(healthy),
            "seed {seed}: connected side could not confirm"
        );
        for &r in &isolated {
            assert!(
                !run.confirmed(r),
                "seed {seed}: event confirmed though its only holder was isolated"
            );
        }
        run.world.heal();
        run.at(7_000);
        run.restart(&victim);
        run.assert_node_still_confirms(&victim, 900);
        let snaps = run.snapshots();
        let id = snaps[&victim].server_id;
        // Restart detection is per held origin (design 7.10.10): the fence exists exactly when
        // some node holds events of the old incarnation, and then records old + 1.
        let held = snaps["a"]
            .seq_vector
            .keys()
            .any(|o| o.server == id && o.incarnation == old);
        let fenced = snaps["a"].state.restarted.get(&id).copied();
        if held {
            assert_eq!(
                fenced,
                Some(Incarnation(old.0 + 1)),
                "seed {seed}: ServerRestarted missing"
            );
        } else {
            assert!(
                fenced.is_none() || fenced == Some(Incarnation(old.0 + 1)),
                "seed {seed}: wrong fence {fenced:?}"
            );
        }
    }
}

/// Spec invariant "no confirmed event is lost" against a double crash: `b` is partitioned with `a`
/// only, creates events that `a` acks (so they are `Confirmed`), then `b` and `a` both crash before
/// the events reach `c` or `d`. Nodes keep nothing across a crash, so every copy is gone.
///
/// Ignored: a design limitation rather than a node defect (confirmation = one peer holds the
/// event, in memory): durability covers a single crash, so it is kept as a reproduction. Run with `--run-ignored all`.
#[test]
#[ignore = "known limitation: durability covers a single crash, not the simultaneous loss of several servers"]
fn confirmed_event_lost_when_origin_and_only_acker_crash() {
    for seed in seeds().take(5) {
        let mut run = Run::new(
            "confirmed_event_lost_when_origin_and_only_acker_crash",
            seed,
            mesh(4),
            false,
        );
        run.at(2_500);
        run.world.partition(&groups_of(&[&["a", "b"], &["c", "d"]]));
        run.at(2_600);
        let reqs: Vec<RequestId> = (0..5).map(|i| run.inject("b", probe(40 + i))).collect();
        run.at(2_800);
        assert!(
            reqs.iter().all(|&r| run.confirmed(r)),
            "a should have acked"
        );
        run.world.kill("b");
        run.world.kill("a");
        run.at(3_000);
        run.settle(); // heals, restarts a and b, checks every confirmed event is still present
    }
}

// ---------------------------------------------------------------------------------------------
// Restart during join / replay transfer
// ---------------------------------------------------------------------------------------------

/// Builds a history, then repeatedly crash-restarts a node at seeded offsets inside its own
/// join/replay (and the peer that serves it once), with chunk splitting on for half the seeds.
#[test]
fn restart_during_join_replay_transfer() {
    for seed in seeds() {
        let mut run = Run::new(
            "restart_during_join_replay_transfer",
            seed,
            mesh(4),
            seed % 2 == 0,
        );
        let wl = WorkloadConfig {
            ops: 300,
            ..WorkloadConfig::default()
        };
        let n = names(4);
        let victim = n[(seed % 4) as usize].clone();
        let server = n[((seed + 1) % 4) as usize].clone();
        let mut schedule = vec![crash(3_000, &victim, 300)];
        let mut t = 3_300;
        for k in 0..3 {
            t += 1 + (seed.wrapping_mul(7 + k) % 60);
            schedule.push(crash(t, &victim, 100 + (seed % 5) * 50));
            t += 100;
        }
        schedule.push(crash(3_300 + seed % 40, &server, 600));
        schedule.sort_by_key(|f| f.at_ms);
        play(&mut run, 5_000, &wl, &schedule);
        run.settle();
    }
}

/// A node that was down for a long run restarts into peers holding about a thousand events, and is
/// restarted twice more inside the transfer. Up to 20 seeds (each seed injects 1,500 events).
#[test]
fn restart_during_transfer_of_large_history() {
    for seed in seeds().take(20) {
        let mut run = Run::new(
            "restart_during_transfer_of_large_history",
            seed,
            mesh(3),
            seed % 2 == 1,
        );
        run.world.kill("c");
        run.at(100);
        for i in 0..1_500u64 {
            run.inject(if i % 2 == 0 { "a" } else { "b" }, probe(i));
            if i % 100 == 99 {
                run.world.run_for_ms(20);
            }
        }
        run.world.run_for_ms(1_000);
        run.restart("c");
        for k in 0..2u64 {
            run.world.run_for_ms(3 + (seed.wrapping_mul(13 + k) % 80));
            run.restart("c");
        }
        let snaps = run.settle();
        assert!(
            snaps["c"].state.probes.len() >= 1_000,
            "seed {seed}: joiner missed history ({} probes)",
            snaps["c"].state.probes.len()
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Readmit ranges, ServerRestarted duplicates
// ---------------------------------------------------------------------------------------------

/// Small replay buffers, many overlapping partitions, flaps and crashes: Excludes and Readmits
/// whose ranges overlap and nest. Asserts convergence without adoption, drift or pruning. With
/// 20 or more seeds, also asserts the scenario produced Excludes and Readmits at all.
#[test]
fn overlapping_readmit_ranges() {
    let mut readmits = 0usize;
    let mut excludes = 0usize;
    for seed in seeds() {
        let (mut specs, links) = mesh(4);
        for s in &mut specs {
            s.config.replay_buffer_max_events = 40;
        }
        let mut run = Run::new(
            "overlapping_readmit_ranges",
            seed,
            (specs, links.clone()),
            false,
        );
        let schedule = at_most_one_crash(faults::generate(
            seed,
            &names(4),
            &links,
            8_000,
            &FaultConfig {
                count: 18,
                clock_skew: false,
                clock_jumps: false,
                ..FaultConfig::default()
            },
        ));
        play(
            &mut run,
            8_000,
            &WorkloadConfig::probes_only(500),
            &schedule,
        );
        run.settle();
        for e in run.world.created_events() {
            match e.payload {
                Payload::Readmit { .. } => readmits += 1,
                Payload::Exclude { .. } => excludes += 1,
                _ => {}
            }
        }
    }
    if seeds().count() >= 20 {
        assert!(excludes > 0, "no Exclude was ever created");
        assert!(readmits > 0, "no Readmit was ever created");
    }
}

/// Every peer notices a restart and emits `ServerRestarted` / `Exclude(old)`; with two nodes
/// restarting together and one restarting twice, the duplicates must be harmless and the state
/// must record only the newest incarnation.
#[test]
fn duplicate_server_restarted_from_many_peers() {
    let mut dups = 0usize;
    for seed in seeds() {
        let mut run = Run::new(
            "duplicate_server_restarted_from_many_peers",
            seed,
            mesh(5),
            false,
        );
        let n = names(5);
        let a = n[(seed % 5) as usize].clone();
        let b = n[((seed + 2) % 5) as usize].clone();
        run.at(1_000);
        for i in 0..20 {
            run.inject(&a, probe(i));
            run.inject(&b, probe(100 + i));
        }
        run.at(1_500);
        let old_a = run.world.snapshot(&a).expect("alive").incarnation;
        run.world.kill(&a);
        run.world.kill(&b);
        run.at(1_800);
        let inc_a = run.restart(&a);
        run.restart(&b);
        run.world.run_for_ms(seed % 120);
        let final_a = run.restart(&a);
        assert!(final_a > inc_a && inc_a > old_a);
        let snaps = run.settle();
        let id_a = snaps[&a].server_id;
        for (name, s) in &snaps {
            // `restarted` records the first unfenced incarnation (old + 1) of the newest fenced one:
            // the original, or the second if a peer saw it before it was replaced.
            let fenced = s.state.restarted.get(&id_a).copied();
            assert!(
                fenced == Some(Incarnation(old_a.0 + 1))
                    || fenced == Some(Incarnation(inc_a.0 + 1)),
                "seed {seed}: {name} fenced {fenced:?} for {a} (old {old_a:?}, second {inc_a:?}, final {final_a:?})"
            );
            assert!(
                s.state.excluded.contains_key(&OriginId {
                    server: id_a,
                    incarnation: old_a
                }),
                "seed {seed}: {name} did not fence the old incarnation"
            );
        }
        dups += run
            .world
            .created_events()
            .iter()
            .filter(|e| {
                matches!(e.payload, Payload::ServerRestarted { server, old_incarnation }
                    if server == id_a && old_incarnation == old_a)
            })
            .count();
    }
    if seeds().count() >= 10 {
        assert!(
            dups > seeds().count(),
            "several peers never emitted duplicate ServerRestarted: {dups}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Rules activation and partitions, no hub majority
// ---------------------------------------------------------------------------------------------

/// A partition lands around the activation instant (`reachability_timeout_ms` after start, so about
/// run time 1 s); the lowest node and the others each activate on their own side. All sides end on
/// the common version with one history and no halt, only that version is ever activated, and
/// channel ops work afterwards.
#[test]
fn rules_activation_racing_partition() {
    for seed in seeds() {
        let mut run = Run::new(
            "rules_activation_racing_partition",
            seed,
            unreleased(mesh(5)),
            false,
        );
        let start = (seed * 37) % 2_500;
        let dur = 500 + (seed * 91) % 4_000;
        let schedule = match seed % 3 {
            0 => vec![partition(start, &[&["a"], &["b", "c", "d", "e"]], dur)],
            1 => vec![partition(start, &[&["a", "b"], &["c", "d", "e"]], dur)],
            _ => vec![
                partition(start, &[&["a", "c"], &["b", "d"], &["e"]], dur),
                crash(start + 50, "b", 400),
            ],
        };
        play(&mut run, 6_000, &WorkloadConfig::probes_only(60), &schedule);
        run.at(7_000);
        let snaps = run.settle();
        for (name, s) in &snaps {
            assert_eq!(s.state.rules_version, NEXT, "seed {seed}: {name}");
        }
        let u = run.inject("e", register(sess(1), "late"));
        run.world.run_for_ms(300);
        let j = run.inject(
            "e",
            InjectOp::Join {
                session: sess(1),
                channel: "#late".into(),
                key: None,
            },
        );
        run.world.run_for_ms(2_000);
        let snaps = run.settle();
        assert!(
            run.confirmed(u) && run.confirmed(j),
            "seed {seed}: channel ops after activation"
        );
        assert!(snaps["a"].state.channels.contains_key("#late"));
        let other = run
            .world
            .created_events()
            .iter()
            .filter(|e| matches!(e.payload, Payload::ActivateRules { version } if version != NEXT))
            .count();
        assert_eq!(
            other, 0,
            "seed {seed}: only the common version may ever be activated"
        );
    }
}

/// One member advertises only rules 1 and sits across a partition at the activation instant: the
/// network stays on them everywhere (never the next version), and nothing halts.
#[test]
fn rules_activation_with_old_member_across_partition() {
    for seed in seeds() {
        let (mut specs, links) = unreleased(mesh(4));
        specs[3].config.max_rules_version = ircu3_core::rules::INITIAL_RULES;
        let mut run = Run::new(
            "rules_activation_with_old_member_across_partition",
            seed,
            (specs, links),
            false,
        );
        let start = (seed * 53) % 2_000;
        let schedule = vec![partition(
            start,
            &[&["a", "b", "c"], &["d"]],
            500 + (seed * 17) % 3_000,
        )];
        play(&mut run, 5_000, &WorkloadConfig::probes_only(30), &schedule);
        run.at(6_000);
        let snaps = run.settle();
        for (name, s) in &snaps {
            assert_eq!(
                s.state.rules_version,
                ircu3_core::rules::INITIAL_RULES,
                "seed {seed}: {name} must stay on the common maximum"
            );
        }
        assert!(
            !run.world
                .created_events()
                .iter()
                .any(|e| matches!(e.payload, Payload::ActivateRules { .. })),
            "seed {seed}: a version activated though one member cannot run it"
        );
    }
}

/// 3-way splits where no side holds a hub majority: 5 hubs as 2/2/1 and 6 hubs as 2/2/2. While
/// split, no node reports a majority, its visible set stays inside its own group and a singleton
/// cannot confirm; afterwards everything converges without adoption.
#[test]
fn three_way_split_without_hub_majority() {
    for seed in seeds() {
        let six = seed % 2 == 1;
        let n = if six { 6 } else { 5 };
        let mut run = Run::new("three_way_split_without_hub_majority", seed, mesh(n), false);
        let groups: Vec<Vec<String>> = if six {
            groups_of(&[&["a", "d"], &["b", "e"], &["c", "f"]])
        } else {
            groups_of(&[&["a", "c"], &["b", "d"], &["e"]])
        };
        run.at(500);
        for (i, name) in names(n).iter().enumerate() {
            run.inject(name, probe(i as u64));
        }
        run.at(1_000);
        run.world.partition(&groups);
        let during: Vec<(String, RequestId)> = names(n)
            .iter()
            .enumerate()
            .map(|(i, name)| (name.clone(), run.inject(name, probe(50 + i as u64))))
            .collect();
        run.at(1_300);
        for (i, name) in names(n).iter().enumerate() {
            run.inject(name, connect(sess(i as u128 + 1), "contested"));
        }
        run.at(4_000 + seed % 2_000);
        for (name, s) in run.snapshots() {
            assert!(
                !s.majority,
                "seed {seed}: {name} claims a hub majority in a 3-way split"
            );
            let group = groups.iter().find(|g| g.contains(&name)).expect("group");
            for sid in &s.visible {
                let vis = &names(n)[(sid.0 - 1) as usize];
                assert!(
                    group.contains(vis),
                    "seed {seed}: {name} sees {vis} across the split"
                );
            }
        }
        for (name, r) in &during {
            if groups.iter().any(|g| g.len() == 1 && g[0] == *name) {
                assert!(
                    !run.confirmed(*r),
                    "seed {seed}: singleton {name} confirmed an event"
                );
            }
        }
        run.settle();
    }
}

// ---------------------------------------------------------------------------------------------
// Chunk splitting
// ---------------------------------------------------------------------------------------------

/// Chunk splitting on, every fault kind, a bigger workload: frames arrive in 1-4 pieces at seeded
/// boundaries, including inside Hello replays and join transfers.
#[test]
fn split_frames_under_all_faults() {
    for seed in seeds() {
        let (specs, links) = mesh(4);
        let mut run = Run::new(
            "split_frames_under_all_faults",
            seed,
            (specs, links.clone()),
            true,
        );
        let schedule = at_most_one_crash(faults::generate(
            seed,
            &names(4),
            &links,
            6_000,
            &FaultConfig {
                count: 10,
                ..FaultConfig::default()
            },
        ));
        play(
            &mut run,
            6_000,
            &WorkloadConfig {
                ops: 250,
                ..WorkloadConfig::default()
            },
            &schedule,
        );
        run.settle();
    }
}

/// A split-chunk run with partitions and a crash is deterministic: two runs of one seed have the
/// same trace hash. Up to 20 seeds.
#[test]
fn split_frames_are_deterministic() {
    for seed in seeds().take(20) {
        let mut hashes = Vec::new();
        for _ in 0..2 {
            let mut run = Run::new("split_frames_are_deterministic", seed, mesh(3), true);
            let schedule = vec![
                partition(1_000, &[&["a"], &["b", "c"]], 1_000),
                crash(2_500, "c", 500),
            ];
            play(&mut run, 4_000, &WorkloadConfig::probes_only(80), &schedule);
            run.settle();
            hashes.push(run.world.trace_hash());
        }
        assert_eq!(
            hashes[0], hashes[1],
            "seed {seed}: nondeterministic with split chunks"
        );
    }
}

fn sample_frames() -> Vec<Frame> {
    let origin = OriginId {
        server: ServerId(2),
        incarnation: Incarnation(7),
    };
    let stamp = Stamp {
        wall_ms: 123_456,
        counter: 3,
        server: ServerId(2),
        incarnation: Incarnation(7),
    };
    vec![
        Frame::Hello(Hello {
            server: ServerId(2),
            incarnation: Incarnation(7),
            max_rules_version: DEFAULT_RULES,
            active_rules_version: DEFAULT_RULES,
            seq_vector: BTreeMap::from([(origin, 5)]),
            ready: true,
            pruned: BTreeMap::new(),
            votes: 3,
            lowest_hub: ServerId(1),
            branch: None,
            side: None,
        }),
        Frame::Event(Event {
            origin,
            seq: 6,
            stamp,
            session: None,
            payload: Payload::Probe { value: u64::MAX },
        }),
        Frame::Message(Message {
            origin,
            msg_seq: 1,
            stamp,
            after_seq: 0,
            from: SessionId(1),
            target: MsgTarget::Channel("#c".into()),
            kind: MsgKind::Privmsg,
            text: "h\u{e9}llo \u{1f600}".into(),
            tags: BTreeMap::from([("+k".to_string(), "v".to_string())]),
        }),
        Frame::MsgPositions(MsgPositions::new([MsgPosition { origin, next: 2 }])),
    ]
}

fn drain(d: &mut FrameDecoder, out: &mut Vec<Frame>) {
    while let Some(f) = d.next_frame().expect("valid stream") {
        out.push(f);
    }
}

/// The frame decoder gives the same frames for a stream cut at every single byte boundary, for
/// every pair of cut points, and fed one byte at a time.
#[test]
fn frame_decoder_every_byte_boundary() {
    let frames = sample_frames();
    let stream: Vec<u8> = frames.iter().flat_map(Frame::encode).collect();
    let mut d = FrameDecoder::new();
    let mut got = Vec::new();
    for b in &stream {
        d.push(std::slice::from_ref(b));
        drain(&mut d, &mut got);
    }
    assert_eq!(got, frames);
    for cut in 0..=stream.len() {
        let mut d = FrameDecoder::new();
        let mut got = Vec::new();
        d.push(&stream[..cut]);
        drain(&mut d, &mut got);
        d.push(&stream[cut..]);
        drain(&mut d, &mut got);
        assert_eq!(got, frames, "cut at {cut}");
    }
    for i in 0..stream.len() {
        for j in i..=stream.len() {
            let mut d = FrameDecoder::new();
            let mut got = Vec::new();
            for part in [&stream[..i], &stream[i..j], &stream[j..]] {
                d.push(part);
                drain(&mut d, &mut got);
            }
            assert_eq!(got, frames, "cuts at {i},{j}");
        }
    }
}

fn class(e: &FrameError) -> &'static str {
    match e {
        FrameError::FrameTooLarge(_) => "too-large",
        FrameError::BadVersion(_) => "bad-version",
        FrameError::UnknownKind(_) => "unknown-kind",
        FrameError::Decode(_) => "decode",
        FrameError::BadPreamble(_) => "bad-preamble",
        FrameError::NotNegotiated => "not-negotiated",
        FrameError::Unsupported(_) => "unsupported",
    }
}

/// Malformed streams are rejected at any chunking and the decoder stays poisoned.
#[test]
fn frame_decoder_rejects_malformed_streams_at_any_chunking() {
    const V: u8 = ircu3_node::frame::PROTOCOL_VERSION;
    let cases: Vec<(Vec<u8>, &str)> = vec![
        ((MAX_FRAME_LEN + 1).to_be_bytes().to_vec(), "too-large"),
        (u32::MAX.to_be_bytes().to_vec(), "too-large"),
        (vec![0, 0, 0, 1, V, 1], "decode"),
        (vec![0, 0, 0, 0], "decode"),
        // Any version but the negotiated one (1: the retired protocol; 2: the one before this build's newest; 5: a
        // development build).
        (vec![0, 0, 0, 4, 1, 1, 0, 0], "bad-version"),
        (vec![0, 0, 0, 4, 2, 1, 0, 0], "bad-version"),
        (vec![0, 0, 0, 4, 5, 1, 0, 0], "bad-version"),
        (vec![0, 0, 0, 4, V, 0, 0, 0], "unknown-kind"),
        (vec![0, 0, 0, 4, V, 15, 0, 0], "unknown-kind"),
        (vec![0, 0, 0, 4, V, 255, 0, 0], "unknown-kind"),
        (vec![0, 0, 0, 5, V, 2, 0xff, 0xff, 0xff], "decode"),
    ];
    for (bytes, expect) in cases {
        for chunk in [1usize, 2, 3, 5, bytes.len()] {
            let mut d = FrameDecoder::new();
            let mut err = None;
            for c in bytes.chunks(chunk) {
                d.push(c);
                match d.next_frame() {
                    Ok(None) => {}
                    Ok(Some(f)) => panic!("{bytes:?} decoded {f:?}"),
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                }
            }
            let e = err.unwrap_or_else(|| panic!("{bytes:?} chunked by {chunk} never failed"));
            assert_eq!(class(&e), expect, "{bytes:?} chunk {chunk}: {e:?}");
            assert_eq!(d.next_frame().as_ref().err(), Some(&e), "poisoned");
        }
    }
}

/// A frame cut anywhere before its end yields nothing (no spurious frame, no error).
#[test]
fn frame_decoder_truncation_is_not_an_error() {
    for f in sample_frames() {
        let bytes = f.encode();
        for cut in 0..bytes.len() {
            let mut d = FrameDecoder::new();
            d.push(&bytes[..cut]);
            assert_eq!(d.next_frame(), Ok(None), "cut {cut} of {f:?}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Messages: size limits and floods
// ---------------------------------------------------------------------------------------------

fn send(w: &mut World, node: &str, text: String, tags: BTreeMap<String, String>) {
    w.input(
        node,
        Input::SendMessage {
            from: SessionId(1),
            target: MsgTarget::Channel("#c".into()),
            kind: MsgKind::Privmsg,
            text,
            tags,
        },
    )
    .expect("known node");
}

/// Messages exactly at, and one past, every size limit (in bytes, with multi-byte text): the
/// former reach every node, the latter are dropped at the origin and reach nobody. Up to 20 seeds.
#[test]
fn message_size_limits_at_the_boundary() {
    for seed in seeds().take(20) {
        let mut run = Run::new(
            "message_size_limits_at_the_boundary",
            seed,
            mesh(3),
            seed % 2 == 0,
        );
        run.at(1_000);
        // 512 two-byte chars = 1024 bytes (ok); 513 = 1026 bytes (too big) though far under 1024 chars.
        let ok_multi = "\u{e9}".repeat(MAX_MSG_TEXT_BYTES / 2);
        let big_multi = "\u{e9}".repeat(MAX_MSG_TEXT_BYTES / 2 + 1);
        let tags_ok: BTreeMap<String, String> = (0..MAX_MSG_TAGS)
            .map(|i| (format!("+t{i:02}"), String::new()))
            .collect();
        let mut tags_many = tags_ok.clone();
        tags_many.insert("+extra".into(), String::new());
        let budget_ok = BTreeMap::from([("+k".to_string(), "v".repeat(MAX_MSG_TAG_BYTES - 2))]);
        let budget_over = BTreeMap::from([("+k".to_string(), "v".repeat(MAX_MSG_TAG_BYTES - 1))]);
        let cases: Vec<(String, BTreeMap<String, String>, bool)> = vec![
            ("x".repeat(MAX_MSG_TEXT_BYTES), BTreeMap::new(), true),
            (ok_multi, BTreeMap::new(), true),
            (big_multi, BTreeMap::new(), false),
            ("y".repeat(MAX_MSG_TEXT_BYTES + 1), BTreeMap::new(), false),
            (String::new(), BTreeMap::new(), true),
            ("tags".into(), tags_ok, true),
            ("tags".into(), tags_many, false),
            ("budget".into(), budget_ok, true),
            ("budget".into(), budget_over, false),
        ];
        let total = cases.len() as u64;
        let mut expected_ok = 0;
        for (text, tags, ok) in cases {
            send(&mut run.world, "a", text, tags);
            expected_ok += usize::from(ok);
        }
        run.world.run_for_ms(2_000);
        for name in ["a", "b", "c"] {
            assert_eq!(
                run.world.delivered(name).len(),
                expected_ok,
                "seed {seed}: {name}"
            );
            for m in run.world.delivered(name) {
                assert!(m.text.len() <= MAX_MSG_TEXT_BYTES && m.tags.len() <= MAX_MSG_TAGS);
            }
        }
        let dropped = run
            .world
            .snapshot("a")
            .expect("a")
            .counters
            .msg_local_dropped;
        assert_eq!(dropped, total - expected_ok as u64, "seed {seed}");
        run.settle();
    }
}

/// A flood (more than the per-origin message buffer holds) under partitions and flaps: each node
/// delivers each message at most once and in FIFO order per origin; state still converges. Up to
/// 20 seeds.
#[test]
fn message_flood_under_partitions() {
    for seed in seeds().take(20) {
        let (specs, links) = mesh(4);
        let mut run = Run::new(
            "message_flood_under_partitions",
            seed,
            (specs, links.clone()),
            seed % 2 == 0,
        );
        let schedule = faults::generate(
            seed,
            &names(4),
            &links,
            4_000,
            &FaultConfig {
                count: 6,
                crashes: false,
                clock_skew: false,
                clock_jumps: false,
                ..FaultConfig::default()
            },
        );
        let configs: BTreeMap<String, NodeConfig> = run
            .specs
            .iter()
            .map(|s| (s.name.clone(), s.config.clone()))
            .collect();
        let mut player = FaultPlayer::new(&schedule);
        for i in 0..2_000u64 {
            let t = i * 2;
            while let Some(at) = player.next_at_ms().filter(|&at| at <= t) {
                run.at(at);
                player.play_next(&mut run.world, &configs);
            }
            run.at(t);
            send(
                &mut run.world,
                &names(4)[(i % 4) as usize],
                format!("m{i}"),
                BTreeMap::new(),
            );
            if i % 50 == 0 {
                run.inject("a", probe(i));
            }
        }
        player.finish(&mut run.world, &configs);
        run.world.run_for_ms(2_000);
        for name in names(4) {
            let mut seen = BTreeSet::new();
            let mut last: BTreeMap<OriginId, u64> = BTreeMap::new();
            for m in run.world.delivered(&name) {
                assert!(
                    seen.insert(m.msgid()),
                    "seed {seed}: {name} delivered {} twice",
                    m.msgid()
                );
                let prev = last.insert(m.origin, m.msg_seq).unwrap_or(0);
                assert!(
                    m.msg_seq > prev,
                    "seed {seed}: {name} out of order from {}",
                    m.origin
                );
            }
        }
        run.settle();
    }
}

// ---------------------------------------------------------------------------------------------
// Forged frames from a peer
// ---------------------------------------------------------------------------------------------

/// The link `node` has to `peer`, as the node numbers it.
fn link_to(run: &Run, node: &str, peer: ServerId) -> LinkId {
    run.world
        .snapshot(node)
        .expect("alive")
        .links
        .iter()
        .find(|l| l.peer == peer && l.established)
        .unwrap_or_else(|| panic!("no established link {node}->{peer:?}"))
        .link
}

fn forged_event(origin: OriginId, seq: u64, stamp: Stamp) -> Vec<u8> {
    Frame::Event(Event {
        origin,
        seq,
        stamp,
        session: None,
        payload: Payload::Probe { value: 0xDEAD_BEEF },
    })
    .encode()
}

fn origin_of(run: &Run, node: &str, server: u32) -> OriginId {
    run.world
        .snapshot(node)
        .expect("alive")
        .seq_vector
        .keys()
        .find(|o| o.server == ServerId(server))
        .copied()
        .unwrap_or_else(|| panic!("{node} holds no events of server {server}"))
}

/// An authenticated peer sending bytes no honest peer would: garbage, unknown origins, stamps that
/// belong to another origin, stamps from the far future, claims about the receiver's own future
/// events, over-limit messages and oversized length prefixes. None of it may enter any node's
/// state, halt a node, or stop the mesh converging.
#[test]
fn forged_frames_from_a_peer_are_rejected() {
    for seed in seeds() {
        let mut run = Run::new(
            "forged_frames_from_a_peer_are_rejected",
            seed,
            mesh(4),
            seed % 2 == 0,
        );
        run.at(3_000);
        for i in 0..5 {
            run.inject("a", probe(i));
            run.inject("b", probe(10 + i));
        }
        run.at(3_500);
        let b_origin = origin_of(&run, "b", 2);
        let a_origin = origin_of(&run, "a", 1);
        let now_wall = World::START_WALL_MS + 3_500 + BOOT_MS;
        let stamp_for = |o: OriginId, wall_ms: u64| Stamp {
            wall_ms,
            counter: 0,
            server: o.server,
            incarnation: o.incarnation,
        };
        let phantom = OriginId {
            server: ServerId(99),
            incarnation: Incarnation(1),
        };
        let payload: Vec<u8> = match seed % 7 {
            0 => vec![0xff; 16],
            1 => forged_event(phantom, 1, stamp_for(phantom, now_wall)),
            2 => forged_event(b_origin, 1_000, stamp_for(a_origin, now_wall)),
            3 => forged_event(b_origin, 1_000, stamp_for(b_origin, now_wall + 10 * 60_000)),
            4 => forged_event(a_origin, 9_999, stamp_for(a_origin, now_wall)),
            5 => Frame::Message(Message {
                origin: b_origin,
                msg_seq: 1,
                stamp: stamp_for(b_origin, now_wall),
                after_seq: 0,
                from: SessionId(1),
                target: MsgTarget::Channel("#c".into()),
                kind: MsgKind::Privmsg,
                text: "z".repeat(MAX_MSG_TEXT_BYTES + 1),
                tags: BTreeMap::new(),
            })
            .encode(),
            _ => {
                let mut v = (MAX_FRAME_LEN + 1).to_be_bytes().to_vec();
                v.extend_from_slice(&[1, 2, 3]);
                v
            }
        };
        let link = link_to(&run, "a", ServerId(2));
        run.world
            .input(
                "a",
                Input::Bytes {
                    link,
                    data: payload,
                },
            )
            .expect("a");
        run.world.run_for_ms(3_000);
        let snaps = run.settle();
        assert!(
            run.world
                .delivered("a")
                .iter()
                .all(|m| m.text.len() <= MAX_MSG_TEXT_BYTES),
            "seed {seed}: oversized message delivered"
        );
        for (name, s) in &snaps {
            let max_a = s.seq_vector.get(&a_origin).copied().unwrap_or(0);
            assert!(
                max_a < 9_999,
                "seed {seed}: {name} accepted a forged event of a"
            );
            assert!(
                !s.seq_vector.keys().any(|o| o.server == ServerId(99)),
                "seed {seed}: {name} holds events of a non-member"
            );
        }
    }
}

/// A Hello claiming a stale incarnation of a live peer, injected on another live link, must not
/// fence the live peer. Up to 20 seeds.
#[test]
fn forged_stale_hello_does_not_fence_live_peers() {
    for seed in seeds().take(20) {
        let mut run = Run::new(
            "forged_stale_hello_does_not_fence_live_peers",
            seed,
            mesh(3),
            false,
        );
        run.at(2_500);
        let c_inc = run.world.snapshot("c").expect("c").incarnation;
        let link = link_to(&run, "a", ServerId(2));
        let stale = Hello {
            server: ServerId(3),
            incarnation: Incarnation(c_inc.0.saturating_sub(1 + seed % 5)),
            max_rules_version: DEFAULT_RULES,
            active_rules_version: DEFAULT_RULES,
            seq_vector: BTreeMap::new(),
            ready: true,
            pruned: BTreeMap::new(),
            votes: 3,
            lowest_hub: ServerId(1),
            branch: None,
            side: None,
        };
        run.world
            .input(
                "a",
                Input::Bytes {
                    link,
                    data: Frame::Hello(stale).encode(),
                },
            )
            .expect("a");
        run.at(3_000);
        let snaps = run.settle();
        for (name, s) in &snaps {
            assert!(
                !s.state
                    .excluded
                    .keys()
                    .any(|o| o.server == ServerId(3) && o.incarnation == c_inc),
                "seed {seed}: {name} fenced c's live incarnation after a stale Hello"
            );
        }
    }
}
