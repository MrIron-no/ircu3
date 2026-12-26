//! Deterministic simulator: seeded `ChaCha8Rng` world hosting `irc::Server`s (each around a `Node`) with virtual time,
//! links, faults and simulated IRC clients.
//!
//! `run_seed` is the per-seed entry point for sim suites: it plays a seeded workload and a seeded
//! fault schedule into a `World`, heals everything, waits for quiescence, checks invariants, runs
//! the whole thing a second time to prove the trace is deterministic, and on any failure shrinks
//! the fault schedule and panics with `SIM FAILURE seed=<n> suite=<name>`.

pub mod faults;
pub mod net;
pub mod oracle;
pub mod p10peer;
pub mod service;
pub mod workload;
pub mod world;

use std::collections::BTreeMap;
use std::ops::Range;

use ircu3_core::event::Event;
use ircu3_core::ids::OriginId;
use ircu3_core::state::State;
use ircu3_node::config::NodeConfig;
use ircu3_node::frame::ProtocolRange;
use ircu3_node::io::{Counters, NodeSnapshot, Phase};

pub use world::{
    DEFAULT_ACCOUNTS, InjectOutcome, P10_LATENCY_MS, P10_PING_FREQ_MS, P10_REDIAL_MS,
    SIM_SWEEP_INTERVAL_MS, SimLookup, SimNodeSpec, SimWebirc, World, WorldError, WorldOptions,
    network_config, node_specs, sim_client_ip, sim_server_config,
};

/// Virtual time `run_seed` waits after the final heal for the nodes to converge.
pub const QUIESCE_BUDGET_MS: u64 = 120_000;
/// Virtual time the mesh boots (links up, hellos exchanged) before a run's clock starts:
/// workload and fault times (`at_ms`) count from here.
pub const BOOT_MS: u64 = 1_000;
/// Seeds per suite when `SIM_SEEDS` is unset.
pub const DEFAULT_SIM_SEEDS: u64 = 1_000;
/// Seeds for the slow suites (small replay buffers: every seed compacts, excludes, readmits and
/// adopts, about 0.1 s each) when `SIM_SEEDS` is unset; see [`seed_range_capped`].
pub const SLOW_SUITE_DEFAULT_SEEDS: u64 = 100;
/// Seeds for `run_seeds_converge_with_partitions_and_flaps` when `SIM_SEEDS` is unset (the full
/// 1,000 took most of a plain test run); `SIM_SEEDS=1000` still runs the full sweep.
pub const PARTITIONS_FLAPS_DEFAULT_SEEDS: u64 = 300;
/// Seeds for the channel-heavy partition suite when `SIM_SEEDS` is unset.
pub const CHANNEL_SUITE_DEFAULT_SEEDS: u64 = 200;

/// One sim suite: topology, run length, workload and fault mix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimConfig {
    pub suite: String,
    pub nodes: Vec<SimNodeSpec>,
    pub links: Vec<(String, String)>,
    /// Workload and fault start times fall in `[0, duration_ms)`.
    pub duration_ms: u64,
    pub workload: workload::WorkloadConfig,
    pub faults: faults::FaultConfig,
    /// `WorldOptions::split_chunks`.
    pub split_chunks: bool,
    /// Require every live node to converge to one state after the final heal. Turn off only for
    /// fault mixes the node cannot recover from yet.
    pub check_convergence: bool,
    /// `WorldOptions::protocols`: nodes that play a build of other mesh protocol versions.
    pub protocols: BTreeMap<String, ProtocolRange>,
}

impl SimConfig {
    /// Ten virtual seconds of the default workload and faults, no chunk splitting, convergence
    /// checked.
    pub fn new(
        suite: impl Into<String>,
        nodes: Vec<SimNodeSpec>,
        links: Vec<(String, String)>,
    ) -> SimConfig {
        SimConfig {
            suite: suite.into(),
            nodes,
            links,
            duration_ms: 10_000,
            workload: workload::WorkloadConfig::default(),
            faults: faults::FaultConfig::default(),
            split_chunks: false,
            check_convergence: true,
            protocols: BTreeMap::new(),
        }
    }

    fn node_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.nodes.iter().map(|n| n.name.clone()).collect();
        names.sort();
        names
    }
}

/// What one seed did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    pub seed: u64,
    pub trace_hash: [u8; 32],
    /// `state_hash` of every live node after quiescence.
    pub hashes: BTreeMap<String, String>,
    /// Every injected request that ended `Confirmed`, in request order.
    pub confirmed: Vec<(OriginId, u64)>,
    pub faults: Vec<faults::FaultEvent>,
    /// Every event any node or incarnation created.
    pub created: Vec<Event>,
    /// Counters of every live node after quiescence (the current incarnation's only).
    pub counters: BTreeMap<String, Counters>,
    /// Channels in the first live node's state after quiescence.
    pub channels: usize,
}

/// Runs `seed` twice with its generated fault schedule, compares the traces and checks the
/// invariants. On any failure, shrinks the schedule and panics with
/// `SIM FAILURE seed=<n> suite=<name>`, the failed checks and the shrunk schedule.
///
/// Checks: after the final heal every node is alive and none is halted; with
/// `check_convergence`, every node is ready and not stalled, all nodes have equal `state`,
/// `state_hash` and `seq_vector`, no origin is unplaced, and that holds on two consecutive polls
/// `heartbeat_interval_ms + 100` ms apart; every node reports `resolution_drift == 0` and
/// `snapshot_mismatches == 0` (item 8), `adoptions == 0`, `snapshots_loaded == 0`
/// and nothing pruned (base conflicts are rebuilt locally, so
/// `history_rebuilds` may be above 0); both runs have the same `trace_hash`.
pub fn run_seed(seed: u64, config: &SimConfig) -> RunReport {
    run_seed_with(seed, config, &no_extra_checks)
}

/// Extra checks on a finished run, on top of the built-in ones: returns failures (empty = pass).
/// Tests use it to inject a failure that depends on the fault schedule.
type ExtraChecks = dyn Fn(&RunReport) -> Vec<String>;

fn no_extra_checks(_: &RunReport) -> Vec<String> {
    Vec::new()
}

/// `run_seed` with `extra` checks applied to every run, including the shrinking runs.
fn run_seed_with(seed: u64, config: &SimConfig, extra: &ExtraChecks) -> RunReport {
    let schedule = faults::generate(
        seed,
        &config.node_names(),
        &config.links,
        config.duration_ms,
        &config.faults,
    );
    let (report, failures) = run_twice(seed, config, &schedule, extra);
    if failures.is_empty() {
        return report;
    }
    let shrunk = faults::shrink(schedule.clone(), |s| {
        !run_twice(seed, config, s, extra).1.is_empty()
    });
    panic!(
        "{}",
        failure_message(seed, &config.suite, &failures, schedule.len(), &shrunk)
    );
}

/// `run_seed` for every seed in `seed_range()` (`SIM_SEEDS`, `SIM_SEED_BASE`).
pub fn run_seeds(config: &SimConfig) {
    for seed in seed_range() {
        run_seed(seed, config);
    }
}

/// Seeds from `SIM_SEEDS` (count, default 1000) and `SIM_SEED_BASE` (first seed, default 0).
/// Panics on a value that is not a `u64`.
pub fn seed_range() -> Range<u64> {
    parse_seed_range(
        std::env::var("SIM_SEEDS").ok().as_deref(),
        std::env::var("SIM_SEED_BASE").ok().as_deref(),
    )
}

/// `seed_range` for slow suites: an explicit `SIM_SEEDS` is honoured as is; when it is unset the
/// count is `min(DEFAULT_SIM_SEEDS, cap)` (e.g. [`SLOW_SUITE_DEFAULT_SEEDS`]), so a plain test run
/// stays fast and `SIM_SEEDS=1000` still runs the full sweep.
pub fn seed_range_capped(cap: u64) -> Range<u64> {
    parse_seed_range_capped(
        std::env::var("SIM_SEEDS").ok().as_deref(),
        std::env::var("SIM_SEED_BASE").ok().as_deref(),
        cap,
    )
}

/// Runs `f` for every seed of `seeds` on as many threads as the machine has cores, each seed in a world of its own,
/// so a suite with a costly world per seed runs a full sweep (`SIM_SEEDS=1000`) in a fraction of the serial time.
/// Once a seed panics no further seed starts; the panic of the lowest failing seed is raised again here, its message
/// as the seed's own.
pub fn for_each_seed(seeds: Range<u64>, f: impl Fn(u64) + Sync) {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    let count = usize::try_from(seeds.end.saturating_sub(seeds.start)).unwrap_or(usize::MAX);
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(count.max(1));
    let next = AtomicU64::new(seeds.start);
    let stop = AtomicBool::new(false);
    let failed: Mutex<Option<(u64, Box<dyn std::any::Any + Send>)>> = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= seeds.end {
                        break;
                    }
                    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(seed)));
                    if let Err(payload) = run {
                        stop.store(true, Ordering::Relaxed);
                        let mut failed = failed.lock().unwrap_or_else(|p| p.into_inner());
                        if failed.as_ref().is_none_or(|(s, _)| seed < *s) {
                            *failed = Some((seed, payload));
                        }
                    }
                }
            });
        }
    });
    if let Some((_, payload)) = failed.into_inner().unwrap_or_else(|p| p.into_inner()) {
        std::panic::resume_unwind(payload);
    }
}

/// `seed_range_capped` from explicit values.
pub fn parse_seed_range_capped(seeds: Option<&str>, base: Option<&str>, cap: u64) -> Range<u64> {
    let range = parse_seed_range(seeds, base);
    if seeds.is_some() {
        return range;
    }
    range.start..range.start.saturating_add(DEFAULT_SIM_SEEDS.min(cap))
}

/// `seed_range` from explicit values.
pub fn parse_seed_range(seeds: Option<&str>, base: Option<&str>) -> Range<u64> {
    let parse = |var: &str, v: Option<&str>, default: u64| {
        v.map_or(default, |s| {
            s.trim()
                .parse::<u64>()
                .unwrap_or_else(|e| panic!("{var}={s:?} is not a u64: {e}"))
        })
    };
    let count = parse("SIM_SEEDS", seeds, DEFAULT_SIM_SEEDS);
    let base = parse("SIM_SEED_BASE", base, 0);
    base..base.saturating_add(count)
}

/// The text `run_seed` panics with.
pub fn failure_message(
    seed: u64,
    suite: &str,
    failures: &[String],
    original_faults: usize,
    shrunk: &[faults::FaultEvent],
) -> String {
    let mut msg = format!("SIM FAILURE seed={seed} suite={suite}\n");
    for f in failures {
        msg.push_str(&format!("  - {f}\n"));
    }
    msg.push_str(&format!(
        "shrunk fault schedule ({} of {original_faults} faults):\n{}",
        shrunk.len(),
        faults::format_schedule(shrunk)
    ));
    msg
}

/// Two runs of `schedule`: the first run's report and failures, plus a failure if the second
/// run's trace differs.
fn run_twice(
    seed: u64,
    config: &SimConfig,
    schedule: &[faults::FaultEvent],
    extra: &ExtraChecks,
) -> (RunReport, Vec<String>) {
    let (report, mut failures) = run_once(seed, config, schedule);
    failures.extend(extra(&report));
    let (again, _) = run_once(seed, config, schedule);
    if again.trace_hash != report.trace_hash {
        failures.push(format!(
            "nondeterministic: trace_hash {} != {} on the second run",
            hex(&report.trace_hash),
            hex(&again.trace_hash)
        ));
    }
    (report, failures)
}

/// One run of `seed` with an explicit fault schedule: the report and every failed check
/// (empty = pass). No determinism check.
pub fn run_once(
    seed: u64,
    config: &SimConfig,
    schedule: &[faults::FaultEvent],
) -> (RunReport, Vec<String>) {
    let names = config.node_names();
    let configs: BTreeMap<String, NodeConfig> = config
        .nodes
        .iter()
        .map(|n| (n.name.clone(), n.config.clone()))
        .collect();
    let mut world = World::with_options(
        seed,
        config.nodes.clone(),
        config.links.clone(),
        WorldOptions {
            split_chunks: config.split_chunks,
            protocols: config.protocols.clone(),
            ..WorldOptions::default()
        },
    );
    let ops = workload::generate(seed, &names, config.duration_ms, &config.workload);
    let mut player = faults::FaultPlayer::new(schedule);
    let mut requests = Vec::with_capacity(ops.len());
    let mut ops = ops.into_iter().peekable();
    loop {
        let next_fault = player.next_at_ms().filter(|&at| at < config.duration_ms);
        let next_op = ops.peek().map(|o| o.at_ms);
        // Faults first on equal times.
        let fault_first = match (next_fault, next_op) {
            (Some(f), Some(o)) => f <= o,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        if fault_first {
            world.run_until(run_ns(next_fault.unwrap_or_default()));
            player.play_next(&mut world, &configs);
        } else if let Some(op) = ops.next() {
            world.run_until(run_ns(op.at_ms));
            let request = world
                .inject(&op.node, op.op)
                .unwrap_or_else(|e| panic!("workload: {e}"));
            requests.push(request);
        }
    }
    world.run_until(run_ns(config.duration_ms));
    player.finish(&mut world, &configs);

    let mut failures = Vec::new();
    for name in &names {
        if !world.is_alive(name) {
            failures.push(format!("{name} is not alive after the final heal"));
        }
    }
    let views = quiesce(&mut world, config, &mut failures);
    for (name, v) in &views {
        if let Some(reason) = &v.halted {
            failures.push(format!("{name} halted: {reason}"));
        }
        for f in state_invariant_failures(&v.state) {
            failures.push(format!("{name}: {f}"));
        }
    }
    failures.extend(counter_failures(&world));

    let confirmed = requests
        .iter()
        .filter_map(|&r| match world.inject_outcome(r) {
            Some(InjectOutcome::Confirmed { origin, seq }) => Some((origin, seq)),
            _ => None,
        })
        .collect();
    let report = RunReport {
        seed,
        trace_hash: world.trace_hash(),
        hashes: views
            .iter()
            .map(|(n, v)| (n.clone(), v.state_hash.clone()))
            .collect(),
        confirmed,
        faults: schedule.to_vec(),
        created: world.created_events().to_vec(),
        counters: world
            .node_names()
            .into_iter()
            .filter_map(|n| world.snapshot(&n).map(|s| (n, s.counters)))
            .collect(),
        channels: views.values().next().map_or(0, |v| v.state.channels.len()),
    };
    (report, failures)
}

/// Every broken state invariant (empty = all hold): the nick index matches the users; each
/// user's `channels` are exactly the channels holding it; no channel is empty, keyed other than
/// by its folded name, or named invalidly; every member is a user; no member is invited; not
/// both +s and +p; no limit 0; ban/except lists within `rules::LIST_CEILING` and keyed by folded mask. Invited sessions need not be users
/// (stale invites, see the design's implementation notes).
pub fn state_invariant_failures(state: &State) -> Vec<String> {
    use ircu3_core::rules::{LIST_CEILING, casefold_rfc1459, valid_channel_name};
    let mut out = Vec::new();
    if state.nicks.len() != state.users.len() {
        out.push(format!(
            "nick index has {} entries for {} users",
            state.nicks.len(),
            state.users.len()
        ));
    }
    for (key, sid) in &state.nicks {
        if state.users.get(sid).map(|u| casefold_rfc1459(&u.nick)) != Some(key.clone()) {
            out.push(format!(
                "nick index maps {key} to {sid}, which does not hold it"
            ));
        }
    }
    for (sid, user) in &state.users {
        let holding: std::collections::BTreeSet<String> = state
            .channels
            .iter()
            .filter(|(_, c)| c.members.contains_key(sid))
            .map(|(k, _)| k.clone())
            .collect();
        if user.channels != holding {
            out.push(format!(
                "user channels of {sid} are {:?}, but it is a member of {holding:?}",
                user.channels
            ));
        }
    }
    for (key, c) in &state.channels {
        if c.members.is_empty() {
            out.push(format!("empty channel {key}"));
        }
        if casefold_rfc1459(&c.name) != *key {
            out.push(format!(
                "channel {:?} is keyed {key}, not by its folded name",
                c.name
            ));
        }
        if !valid_channel_name(&c.name) {
            out.push(format!("invalid channel name {:?}", c.name));
        }
        for sid in c.members.keys() {
            if !state.users.contains_key(sid) {
                out.push(format!("{key}: member {sid} is not a user"));
            }
        }
        for sid in &c.invites {
            if c.members.contains_key(sid) {
                out.push(format!("{key}: invited member {sid}"));
            }
        }
        if c.modes.secret && c.modes.private {
            out.push(format!("{key}: secret and private"));
        }
        if c.modes.limit == Some(0) {
            out.push(format!("{key}: limit 0"));
        }
        for (list, entries) in [("ban", &c.bans), ("except", &c.excepts)] {
            if entries.len() > LIST_CEILING {
                out.push(format!("{key}: {} {list} entries", entries.len()));
            }
            for (k, e) in entries {
                if casefold_rfc1459(&e.mask) != *k {
                    out.push(format!("{key}: {list} {:?} keyed {k}", e.mask));
                }
            }
        }
    }
    out
}

/// The checks [`run_seed`] makes after quiescence, for a world a test drives itself: every node is alive, ready,
/// not halted or stalled, nothing unplaced, every node holds the same state (`state`, `state_hash`, `seq_vector`),
/// the state invariants ([`state_invariant_failures`]) and the counter invariants hold. Empty = pass.
pub fn mesh_failures(world: &World) -> Vec<String> {
    let mut out = Vec::new();
    for name in world.node_names() {
        if !world.is_alive(&name) {
            out.push(format!("{name} is not alive"));
        }
    }
    let views = views(world);
    if !converged(&views) {
        out.push(divergence_report(&views, 0));
    }
    for (name, v) in &views {
        if let Some(reason) = &v.halted {
            out.push(format!("{name} halted: {reason}"));
        }
        for f in state_invariant_failures(&v.state) {
            out.push(format!("{name}: {f}"));
        }
    }
    out.extend(counter_failures(world));
    out
}

/// Invariants every run must keep on every live node: no fence resolution changed on
/// compaction and no snapshot failed to load (item 8); and, under the history
/// invariant H with local rebuilds, nothing is ever pruned and no snapshot
/// is adopted (`history_rebuilds` may be above 0). A node that joined by snapshot
/// (`snapshot_joins`) holds its provider's base, not the history below it: a restarted server whose
/// old incarnation was alone on its side can only join that way (split-semantics.md, "Lost Merge
/// input"), so its `pruned` is not checked.
///
/// The one adoption a run may hold is a stranded node's (`stranded_rejoins`, `Node::rejoin_if_stranded`): a server
/// that restarted while the network was split joins a branch by snapshot from outside its side, and once that
/// branch's last server inside the side is gone (it died, or restarted onto another branch), taking a ready peer's
/// snapshot is the only way back, by design. Each stranded rejoin may adopt (and load) one snapshot; any other
/// adoption is a failure, as is a node that loaded more snapshots than it adopted. Such a node holds its provider's
/// base as well, so its `pruned` is not checked either.
fn counter_failures(world: &World) -> Vec<String> {
    let mut out = Vec::new();
    for name in world.node_names() {
        let Some(s) = world.snapshot(&name) else {
            continue;
        };
        let c = s.counters;
        for (counter, value) in [
            ("resolution_drift", c.resolution_drift),
            ("snapshot_mismatches", c.snapshot_mismatches),
            ("adoptions", c.adoptions.saturating_sub(c.stranded_rejoins)),
            (
                "snapshots_loaded",
                c.snapshots_loaded.saturating_sub(c.stranded_rejoins),
            ),
        ] {
            if value != 0 {
                out.push(format!(
                    "{name}: {counter} = {value} (beyond {} stranded rejoins)",
                    c.stranded_rejoins
                ));
            }
        }
        if !s.pruned.is_empty() && c.snapshot_joins == 0 && c.stranded_rejoins == 0 {
            out.push(format!("{name}: pruned = {:?}", s.pruned));
        }
    }
    out
}

/// The convergence-relevant part of a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
struct View {
    ready: bool,
    halted: Option<String>,
    stalled: bool,
    phase: Phase,
    state_hash: String,
    state: State,
    seq_vector: BTreeMap<OriginId, u64>,
    unplaced: BTreeMap<OriginId, u64>,
}

impl From<NodeSnapshot> for View {
    fn from(s: NodeSnapshot) -> View {
        View {
            ready: s.ready,
            halted: s.halted,
            stalled: s.stalled,
            phase: s.phase,
            state_hash: s.state_hash,
            state: s.state,
            seq_vector: s.seq_vector,
            unplaced: s.unplaced,
        }
    }
}

fn views(world: &World) -> BTreeMap<String, View> {
    world
        .node_names()
        .into_iter()
        .filter_map(|n| world.snapshot(&n).map(|s| (n, View::from(s))))
        .collect()
}

/// Converged (every node is alive after the final heal, so nothing may be
/// unplaced). The skeleton's `state_hash` is empty everywhere, so `state` is compared as well.
fn converged(views: &BTreeMap<String, View>) -> bool {
    let mut it = views.values();
    let Some(first) = it.next() else {
        return true;
    };
    let ok = |v: &View| v.ready && v.halted.is_none() && !v.stalled && v.unplaced.is_empty();
    ok(first)
        && it.all(|v| {
            ok(v)
                && v.state_hash == first.state_hash
                && v.state == first.state
                && v.seq_vector == first.seq_vector
        })
}

/// Polls every `heartbeat_interval_ms + 100` virtual ms until two consecutive polls are equal
/// (and converged, if checked) or the budget runs out. Returns the last poll.
fn quiesce(
    world: &mut World,
    config: &SimConfig,
    failures: &mut Vec<String>,
) -> BTreeMap<String, View> {
    let interval = config
        .nodes
        .iter()
        .map(|n| n.config.heartbeat_interval_ms)
        .max()
        .unwrap_or(0)
        + 100;
    let mut prev: Option<BTreeMap<String, View>> = None;
    let mut waited = 0;
    loop {
        world.run_for_ms(interval);
        waited += interval;
        let now = views(world);
        let stable = prev.as_ref() == Some(&now);
        if stable && (!config.check_convergence || converged(&now)) {
            return now;
        }
        if waited >= QUIESCE_BUDGET_MS {
            if config.check_convergence {
                failures.push(divergence_report(&now, waited));
            }
            return now;
        }
        prev = Some(now);
    }
}

fn divergence_report(views: &BTreeMap<String, View>, waited_ms: u64) -> String {
    let mut msg = format!("no convergence within {waited_ms}ms after the final heal:");
    for (name, v) in views {
        msg.push_str(&format!(
            "\n      {name}: ready={} halted={:?} stalled={} phase={:?} state_hash={:?} \
             seq_vector={:?} unplaced={:?} probes={} users={} nicks={}",
            v.ready,
            v.halted,
            v.stalled,
            v.phase,
            v.state_hash,
            v.seq_vector,
            v.unplaced,
            v.state.probes.len(),
            v.state.users.len(),
            v.state.nicks.len(),
        ));
    }
    msg
}

/// World mono time of run time `ms` (after `BOOT_MS`).
fn run_ns(ms: u64) -> u64 {
    BOOT_MS.saturating_add(ms).saturating_mul(1_000_000)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use ircu3_core::ids::{ServerId, SessionId};
    use ircu3_node::io::InjectOp;

    use super::*;
    use crate::faults::{FaultConfig, FaultEvent, FaultKind};
    use crate::workload::WorkloadConfig;

    fn topology(n: &[&str]) -> (Vec<SimNodeSpec>, Vec<(String, String)>) {
        let members: Vec<(String, ServerId)> = n
            .iter()
            .zip(1u32..)
            .map(|(name, i)| (name.to_string(), ServerId(i)))
            .collect();
        let mut links = Vec::new();
        for (i, a) in n.iter().enumerate() {
            for b in &n[i + 1..] {
                links.push((a.to_string(), b.to_string()));
            }
        }
        (node_specs(&members, &links), links)
    }

    fn config(suite: &str) -> SimConfig {
        let (nodes, links) = topology(&["a", "b", "c", "d"]);
        SimConfig::new(suite, nodes, links)
    }

    /// Clock skew and jumps only: they never lose an event on a flooding mesh.
    fn clocks_only(suite: &str) -> SimConfig {
        SimConfig {
            faults: FaultConfig::clocks_only(8),
            ..config(suite)
        }
    }

    /// Partitions and link flaps (plus clock faults): events lost while links are down come
    /// back through the Hello replay on relink.
    fn partitions_and_flaps(suite: &str) -> SimConfig {
        SimConfig {
            faults: FaultConfig {
                crashes: false,
                ..FaultConfig::default()
            },
            ..config(suite)
        }
    }

    fn panic_text(r: Result<RunReport, Box<dyn std::any::Any + Send>>) -> Option<String> {
        let payload = r.err()?;
        Some(
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default(),
        )
    }

    #[test]
    fn run_seed_50_seeds_converges_with_clock_faults() {
        let cfg = clocks_only("clocks");
        for seed in 0..50 {
            let r = run_seed(seed, &cfg);
            assert_eq!(r.seed, seed);
            assert_eq!(r.hashes.len(), 4, "every node live and reported");
            assert_eq!(r.faults.len(), 8);
            // Probes confirm in the skeleton; Connect / NickChange / Quit are refused for now.
            let probes = r
                .created
                .iter()
                .filter(|e| matches!(e.payload, ircu3_core::event::Payload::Probe { .. }))
                .count();
            assert!(probes > 0, "seed {seed}");
            assert_eq!(r.confirmed.len(), injected(&r).len(), "seed {seed}");
        }
    }

    #[test]
    fn run_seeds_converge_with_partitions_and_flaps() {
        // `SIM_SEEDS` seeds (default `PARTITIONS_FLAPS_DEFAULT_SEEDS`), convergence checked.
        let cfg = partitions_and_flaps("partitions-flaps");
        let mut partitions = 0;
        let mut flaps = 0;
        for seed in seed_range_capped(PARTITIONS_FLAPS_DEFAULT_SEEDS) {
            let r = run_seed(seed, &cfg);
            assert_eq!(r.hashes.len(), 4, "seed {seed}");
            for f in &r.faults {
                match f.kind {
                    FaultKind::Partition { .. } => partitions += 1,
                    FaultKind::LinkFlap { .. } => flaps += 1,
                    _ => {}
                }
            }
        }
        // A handful of seeds may happen to draw only one of the two kinds.
        if seed_range_capped(PARTITIONS_FLAPS_DEFAULT_SEEDS).count() >= 20 {
            assert!(partitions > 0 && flaps > 0, "{partitions} {flaps}");
        }
    }

    #[test]
    fn run_seed_partition_heavy_converges() {
        // Only partitions and flaps, many of them, and only probes: every event must cross.
        let cfg = SimConfig {
            workload: WorkloadConfig::probes_only(80),
            faults: FaultConfig {
                count: 12,
                crashes: false,
                clock_skew: false,
                clock_jumps: false,
                ..FaultConfig::default()
            },
            ..config("partition-heavy")
        };
        for seed in 0..100 {
            let r = run_seed(seed, &cfg);
            let first = r.hashes.values().next().cloned();
            assert!(r.hashes.values().all(|h| Some(h) == first.as_ref()));
        }
    }

    #[test]
    fn run_seed_200_seeds_all_faults_converge() {
        // Crashes included: a restarted node starts empty, Joining, and its ready peers' Hello
        // replay hands it every held event (nothing is ever pruned).
        let cfg = config("all-faults");
        let mut kinds = std::collections::BTreeSet::new();
        for seed in seed_range_capped(200) {
            let r = run_seed(seed, &cfg);
            for f in &r.faults {
                let kind = f.kind.to_string();
                kinds.insert(kind.split(' ').next().unwrap_or_default().to_string());
            }
        }
        assert_eq!(kinds.len(), 5, "every fault kind exercised");
    }

    /// `config(suite)` with `replay_buffer_max_events` lowered to `max` on every node.
    fn small_buffer(suite: &str, max: u64) -> SimConfig {
        let mut cfg = config(suite);
        for n in &mut cfg.nodes {
            n.config.replay_buffer_max_events = max;
        }
        cfg
    }

    /// Every Exclude is restart detection's, of a server the schedule crashed (`config`'s servers are `a`, `b`, ...
    /// with ids 1, 2, ...): the buffer limit never excludes.
    fn only_restarted_servers_excluded(r: &RunReport) {
        let crashed: std::collections::BTreeSet<ServerId> = r
            .faults
            .iter()
            .filter_map(|f| match &f.kind {
                FaultKind::Crash { node, .. } => ["a", "b", "c", "d"]
                    .iter()
                    .zip(1u32..)
                    .find(|(n, _)| *n == node)
                    .map(|(_, i)| ServerId(i)),
                _ => None,
            })
            .collect();
        for e in &r.created {
            if let ircu3_core::event::Payload::Exclude { origin, .. } = e.payload {
                assert!(
                    crashed.contains(&origin.server),
                    "seed {}: {:?} excluded {origin:?}, whose server never restarted",
                    r.seed,
                    e.origin
                );
            }
        }
    }

    #[test]
    fn run_seeds_small_buffer_with_flaps_and_clock_faults_converge() {
        // `SIM_SEEDS` seeds (default `SLOW_SUITE_DEFAULT_SEEDS`). Compaction runs on every tick; with no member unreachable for long
        // the buffer limit never needs to exclude anyone, and everything converges.
        let cfg = SimConfig {
            workload: WorkloadConfig {
                ops: 300,
                ..WorkloadConfig::default()
            },
            faults: FaultConfig {
                partitions: false,
                crashes: false,
                ..FaultConfig::default()
            },
            ..small_buffer("small-buffer-flaps", 50)
        };
        for seed in seed_range_capped(SLOW_SUITE_DEFAULT_SEEDS) {
            run_seed(seed, &cfg);
        }
    }

    #[test]
    fn run_seeds_small_buffer_with_partitions_converge() {
        // `SIM_SEEDS` seeds (default `SLOW_SUITE_DEFAULT_SEEDS`). Partitions push the log over the limit: each side
        // partitions instead of excluding, and the heal is a Merge.
        let cfg = SimConfig {
            workload: WorkloadConfig::probes_only(400),
            faults: FaultConfig {
                crashes: false,
                clock_skew: false,
                clock_jumps: false,
                ..FaultConfig::default()
            },
            ..small_buffer("small-buffer-partitions-v4", 50)
        };
        for seed in seed_range_capped(SLOW_SUITE_DEFAULT_SEEDS) {
            let r = run_seed(seed, &cfg);
            assert_eq!(r.hashes.len(), 4, "seed {seed}");
            only_restarted_servers_excluded(&r);
        }
    }

    #[test]
    fn run_seeds_small_buffer_with_crashes_converge() {
        // `SIM_SEEDS` seeds (default `SLOW_SUITE_DEFAULT_SEEDS`). Every fault kind, crashes included, over a small
        // replay buffer: nodes compact and partition while others crash and rejoin.
        let cfg = SimConfig {
            workload: WorkloadConfig {
                ops: 300,
                ..WorkloadConfig::default()
            },
            faults: FaultConfig {
                count: 10,
                ..FaultConfig::default()
            },
            ..small_buffer("small-buffer-crashes-v4", 50)
        };
        for seed in seed_range_capped(SLOW_SUITE_DEFAULT_SEEDS) {
            let r = run_seed(seed, &cfg);
            assert_eq!(r.hashes.len(), 4, "seed {seed}");
            only_restarted_servers_excluded(&r);
        }
    }

    #[test]
    fn split_and_restart_seeds_converge() {
        // Runs that once diverged, each with its suite's config: all-faults 36 (a restart, then a split: equal seq
        // vectors, different states), small-buffer partitions 11 and crashes 28 and 65 (a side frozen by Excludes of
        // current incarnations, or an old incarnation's exclusion on one side only).
        let all_faults = config("all-faults");
        run_seed(36, &all_faults);
        let partitions = SimConfig {
            workload: WorkloadConfig::probes_only(400),
            faults: FaultConfig {
                crashes: false,
                clock_skew: false,
                clock_jumps: false,
                ..FaultConfig::default()
            },
            ..small_buffer("small-buffer-partitions-v4", 50)
        };
        run_seed(11, &partitions);
        let crashes = SimConfig {
            workload: WorkloadConfig {
                ops: 300,
                ..WorkloadConfig::default()
            },
            faults: FaultConfig {
                count: 10,
                ..FaultConfig::default()
            },
            ..small_buffer("small-buffer-crashes-v4", 50)
        };
        for seed in [28, 65] {
            run_seed(seed, &crashes);
        }
    }

    #[test]
    fn a_merge_whose_offering_server_crashed_converges() {
        // The heal leader emits a Merge while one side state is held only by the server that offered it, which then
        // crashes.
        run_seed(202, &config("all-faults"));
        let crashes = SimConfig {
            workload: WorkloadConfig {
                ops: 300,
                ..WorkloadConfig::default()
            },
            faults: FaultConfig {
                count: 10,
                ..FaultConfig::default()
            },
            ..small_buffer("small-buffer-crashes-v4", 50)
        };
        run_seed(202, &crashes);
    }

    #[test]
    fn run_seed_with_chunk_splitting_converges() {
        let cfg = SimConfig {
            split_chunks: true,
            ..clocks_only("split")
        };
        for seed in 0..20 {
            run_seed(seed, &cfg);
        }
    }

    #[test]
    fn run_seed_is_deterministic() {
        let cfg = config("determinism");
        for seed in [0, 7, 49] {
            assert_eq!(run_seed(seed, &cfg), run_seed(seed, &cfg), "seed {seed}");
        }
        assert_ne!(run_seed(1, &cfg).trace_hash, run_seed(2, &cfg).trace_hash);
    }

    #[test]
    fn workload_does_not_depend_on_the_fault_schedule() {
        let cfg = clocks_only("independence");
        let schedule = faults::generate(
            3,
            &cfg.node_names(),
            &cfg.links,
            cfg.duration_ms,
            &cfg.faults,
        );
        let (full, f1) = run_once(3, &cfg, &schedule);
        let (none, f2) = run_once(3, &cfg, &[]);
        assert!(f1.is_empty() && f2.is_empty(), "{f1:?} {f2:?}");
        let payloads =
            |r: &RunReport| -> Vec<_> { r.created.iter().map(|e| e.payload.clone()).collect() };
        assert_eq!(payloads(&full), payloads(&none));
        assert_eq!(none.faults, Vec::<FaultEvent>::new());
    }

    #[test]
    fn divergence_panics_with_seed_suite_and_shrunk_schedule() {
        // Replay makes these runs converge, so the failure is injected: any schedule with a
        // partition "fails". Shrinking must reduce it to a single partition.
        let cfg = SimConfig {
            workload: WorkloadConfig::probes_only(60),
            faults: FaultConfig {
                count: 6,
                clock_skew: false,
                clock_jumps: false,
                ..FaultConfig::default()
            },
            ..config("diverge")
        };
        let injected = |r: &RunReport| -> Vec<String> {
            if r.faults
                .iter()
                .any(|f| matches!(f.kind, FaultKind::Partition { .. }))
            {
                vec!["injected: schedule has a partition".to_string()]
            } else {
                Vec::new()
            }
        };
        let mut failed = 0;
        for seed in 0..5 {
            let Some(msg) = panic_text(catch_unwind(AssertUnwindSafe(|| {
                run_seed_with(seed, &cfg, &injected)
            }))) else {
                continue;
            };
            failed += 1;
            assert!(
                msg.starts_with(&format!("SIM FAILURE seed={seed} suite=diverge\n")),
                "{msg}"
            );
            assert!(
                msg.contains("  - injected: schedule has a partition\n"),
                "{msg}"
            );
            assert!(!msg.contains("no convergence within"), "{msg}");
            assert!(msg.contains(" of 6 faults):"), "{msg}");
            // The shrunk schedule is the single partition that still reproduces.
            let shown: Vec<&str> = msg
                .lines()
                .skip_while(|l| !l.starts_with("shrunk"))
                .skip(1)
                .collect();
            assert_eq!(shown.len(), 1, "{msg}");
            assert!(shown[0].contains(" partition "), "{msg}");
        }
        assert!(failed > 0, "some seed's schedule has a partition");
        // Without the injected check the same seeds pass, convergence included.
        for seed in 0..5 {
            run_seed(seed, &cfg);
        }
    }

    #[test]
    fn real_divergence_is_reported_as_no_convergence() {
        // A node with no links at all cannot converge with the others; the check reports it.
        let (mut nodes, links) = topology(&["a", "b"]);
        let (all, _) = topology(&["a", "b", "c"]);
        nodes.extend(all.into_iter().filter(|n| n.name == "c"));
        let cfg = SimConfig {
            workload: WorkloadConfig::probes_only(10),
            faults: FaultConfig::none(),
            ..SimConfig::new("lonely", nodes, links)
        };
        let (_, failures) = run_once(0, &cfg, &[]);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures[0].starts_with("no convergence within"),
            "{failures:?}"
        );
    }

    #[test]
    fn run_once_without_faults_converges_and_confirms_probes() {
        let cfg = SimConfig {
            workload: WorkloadConfig::probes_only(30),
            faults: FaultConfig::none(),
            ..config("plain")
        };
        let (r, failures) = run_once(11, &cfg, &[]);
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(r.confirmed.len(), 30);
        assert_eq!(injected(&r).len(), 30);
    }

    /// Created events other than the node-internal ones (`ActivateRules`, fences, restarts):
    /// the workload's injections.
    fn injected(r: &RunReport) -> Vec<&ircu3_core::event::Event> {
        use ircu3_core::event::Payload;
        r.created
            .iter()
            .filter(|e| {
                !matches!(
                    e.payload,
                    Payload::ActivateRules { .. }
                        | Payload::Exclude { .. }
                        | Payload::Readmit { .. }
                        | Payload::ServerRestarted { .. }
                )
            })
            .collect()
    }

    /// The versions of every `ActivateRules` created in the run.
    fn activations(r: &RunReport) -> Vec<u16> {
        r.created
            .iter()
            .filter_map(|e| match e.payload {
                ircu3_core::event::Payload::ActivateRules { version } => Some(version),
                _ => None,
            })
            .collect()
    }

    /// The rules version the activation suites advertise (under `allow_unreleased_rules`, needed once it is above the
    /// released ones); a node held back advertises `INITIAL_RULES`.
    const NEXT: u16 = ircu3_core::rules::UNRELEASED_MAX_RULES;

    /// `cfg` with every node advertising [`NEXT`] (`allow_unreleased_rules`).
    fn unreleased(mut cfg: SimConfig) -> SimConfig {
        for n in &mut cfg.nodes {
            n.config.allow_unreleased_rules = true;
            n.config.max_rules_version = NEXT;
        }
        cfg
    }

    /// Default nodes advertise the build's highest released rules version: the network activates it once.
    #[test]
    fn a_network_of_default_nodes_activates_the_released_rules() {
        let cfg = SimConfig {
            faults: FaultConfig::none(),
            ..config("activation-none")
        };
        let (r, failures) = run_once(0, &cfg, &[]);
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(
            activations(&r),
            vec![ircu3_core::rules::SUPPORTED_MAX_RULES]
        );
    }

    #[test]
    fn fresh_network_activates_a_common_version_once() {
        // Every node advertises the next version: the lowest member activates it, once, in every seed; nobody halts
        // (`run_once` fails on a halted node).
        let cfg = unreleased(SimConfig {
            faults: FaultConfig::none(),
            ..config("activation")
        });
        for seed in 0..20 {
            let (r, failures) = run_once(seed, &cfg, &[]);
            assert!(failures.is_empty(), "seed {seed}: {failures:?}");
            assert_eq!(activations(&r), vec![NEXT], "seed {seed}");
        }
    }

    #[test]
    fn run_seed_with_faults_activates_the_common_version() {
        // Under partitions and flaps activation may be emitted more than once (a harmless
        // duplicate from each side's lowest member), but always the common version and never a halt.
        let cfg = unreleased(partitions_and_flaps("activation-faults"));
        for seed in 0..20 {
            let r = run_seed(seed, &cfg);
            let acts = activations(&r);
            assert!(!acts.is_empty(), "seed {seed}");
            assert!(acts.iter().all(|&v| v == NEXT), "seed {seed}: {acts:?}");
        }
    }

    /// A rolling upgrade's mixed mesh: nodes `b` and `d` run a build that also speaks the test-only protocol after
    /// the current one, `a` and `c` this one, under the usual partitions, flaps, crashes and clock faults. Links
    /// between the two builds speak this build's newest protocol, the link between the new ones the next protocol,
    /// and the mesh converges as a single-build one does: no frame of either build closes a link of the other.
    #[test]
    fn run_seeds_converge_in_a_mixed_protocol_mesh() {
        use ircu3_node::frame::ProtocolVersion;
        let new = ProtocolRange {
            min: ProtocolVersion::V2,
            max: ProtocolVersion::TEST_NEXT,
        };
        let mut cfg = config("mixed-protocol");
        cfg.protocols = BTreeMap::from([("b".to_string(), new), ("d".to_string(), new)]);
        for seed in seed_range_capped(CHANNEL_SUITE_DEFAULT_SEEDS) {
            let r = run_seed(seed, &cfg);
            assert_eq!(r.hashes.len(), 4, "seed {seed}");
            for (name, c) in &r.counters {
                assert_eq!(c.protocol_mismatches, 0, "seed {seed}: {name}");
            }
        }
    }

    #[test]
    fn a_member_without_the_version_prevents_its_activation() {
        let mut cfg = unreleased(SimConfig {
            faults: FaultConfig::none(),
            ..config("mixed-version")
        });
        cfg.nodes[1].config.max_rules_version = ircu3_core::rules::INITIAL_RULES;
        for seed in 0..5 {
            let (r, failures) = run_once(seed, &cfg, &[]);
            assert!(failures.is_empty(), "seed {seed}: {failures:?}");
            assert_eq!(activations(&r), Vec::<u16>::new(), "seed {seed}");
        }
    }

    #[test]
    fn run_once_reports_a_dead_node_left_by_the_schedule_is_restarted() {
        let cfg = config("restart");
        // A crash whose restart lands after the run ends: the final heal restarts it.
        let schedule = vec![FaultEvent {
            at_ms: cfg.duration_ms - 10,
            kind: FaultKind::Crash {
                node: "b".into(),
                restart_after_ms: 5_000,
            },
        }];
        let (r, failures) = run_once(0, &cfg, &schedule);
        assert!(failures.is_empty(), "{failures:?}");
        assert!(r.hashes.contains_key("b"));
    }

    #[test]
    fn failure_message_format() {
        let shrunk = vec![FaultEvent {
            at_ms: 5,
            kind: FaultKind::ClockJump {
                node: "a".into(),
                delta_ms: 100,
            },
        }];
        assert_eq!(
            failure_message(42, "conv", &["a halted: x".to_string()], 7, &shrunk),
            "SIM FAILURE seed=42 suite=conv\n  - a halted: x\n\
             shrunk fault schedule (1 of 7 faults):\n  t=5ms clock-jump a +100ms"
        );
    }

    #[test]
    fn capped_seed_range_applies_only_without_an_explicit_count() {
        assert_eq!(parse_seed_range_capped(None, None, 100), 0..100);
        assert_eq!(parse_seed_range_capped(None, Some("5"), 100), 5..105);
        assert_eq!(parse_seed_range_capped(None, None, 5_000), 0..1_000);
        assert_eq!(parse_seed_range_capped(Some("1000"), None, 100), 0..1_000);
        assert_eq!(parse_seed_range_capped(Some("3"), Some("9"), 100), 9..12);
    }

    #[test]
    fn seed_range_honours_env_values() {
        assert_eq!(parse_seed_range(None, None), 0..1_000);
        assert_eq!(parse_seed_range(Some("50"), None), 0..50);
        assert_eq!(parse_seed_range(Some("10"), Some("100")), 100..110);
        assert_eq!(parse_seed_range(None, Some(" 7 ")), 7..1_007);
        assert_eq!(parse_seed_range(Some("0"), Some("3")), 3..3);
        let bad = catch_unwind(|| parse_seed_range(Some("many"), None));
        assert!(bad.is_err());
    }

    /// A state with alice (op) and bob in `#x`, both consistent.
    fn channel_state() -> State {
        use ircu3_core::state::{Channel, Membership, User};
        let user = |nick: &str, chans: &[&str]| User {
            nick: nick.into(),
            ident: "i".into(),
            host: "h".into(),
            owner: OriginId {
                server: ServerId(1),
                incarnation: ircu3_core::ids::Incarnation(1),
            },
            generation: ircu3_core::ids::Generation(0),
            realname: String::new(),
            account: None,
            away: None,
            channels: chans.iter().map(|c| c.to_string()).collect(),
            invisible: false,
            nick_ts: ircu3_core::hlc::Stamp::ZERO,
            hydra: None,
            ip: String::new(),
            umodes: Default::default(),
            oper: None,
            silence: Vec::new(),
            resume: None,
            bot: false,
            account_meta: Default::default(),
            connected_ms: 0,
        };
        let (alice, bob) = (SessionId(1), SessionId(2));
        let mut st = State::new();
        st.users.insert(alice, user("alice", &["#x"]));
        st.users.insert(bob, user("Bob", &["#x"]));
        st.nicks.insert("alice".into(), alice);
        st.nicks.insert("bob".into(), bob);
        st.channels.insert(
            "#x".into(),
            Channel {
                name: "#X".into(),
                created: ircu3_core::hlc::Stamp::ZERO,
                members: [
                    (
                        alice,
                        Membership {
                            op: true,
                            voice: false,
                            delayed: false,
                        },
                    ),
                    (bob, Membership::default()),
                ]
                .into(),
                modes: ircu3_core::rules::DEFAULT_CHANNEL_MODES,
                topic: None,
                bans: BTreeMap::new(),
                excepts: BTreeMap::new(),
                invites: Default::default(),
            },
        );
        st
    }

    #[test]
    fn state_invariants_accept_a_consistent_state() {
        assert_eq!(
            state_invariant_failures(&channel_state()),
            Vec::<String>::new()
        );
        assert_eq!(
            state_invariant_failures(&State::new()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn state_invariants_report_each_broken_rule() {
        let check = |f: &dyn Fn(&mut State), want: &str| {
            let mut st = channel_state();
            f(&mut st);
            let failures = state_invariant_failures(&st);
            assert!(
                failures.iter().any(|m| m.contains(want)),
                "{want:?} not in {failures:?}"
            );
        };
        // Reverse index out of sync.
        check(
            &|st| {
                st.users
                    .get_mut(&SessionId(2))
                    .expect("present")
                    .channels
                    .clear();
            },
            "user channels",
        );
        // Empty channel.
        check(
            &|st| {
                let c = st.channels.get_mut("#x").expect("present");
                c.members.clear();
                for u in st.users.values_mut() {
                    u.channels.clear();
                }
            },
            "empty channel",
        );
        // Member that is not a user.
        check(
            &|st| {
                st.users.remove(&SessionId(2));
                st.nicks.remove("bob");
            },
            "not a user",
        );
        // Nick index inconsistent.
        check(
            &|st| {
                st.nicks.insert("carol".into(), SessionId(1));
            },
            "nick index",
        );
        // Channel key not the folded name.
        check(
            &|st| {
                let c = st.channels.remove("#x").expect("present");
                st.channels.insert("#y".into(), c);
            },
            "folded name",
        );
        // Invited member.
        check(
            &|st| {
                st.channels
                    .get_mut("#x")
                    .expect("present")
                    .invites
                    .insert(SessionId(2));
            },
            "invited member",
        );
        // Secret and private together.
        check(
            &|st| {
                let m = &mut st.channels.get_mut("#x").expect("present").modes;
                m.secret = true;
                m.private = true;
            },
            "secret and private",
        );
    }

    #[test]
    fn run_seeds_channel_heavy_with_partitions_converge() {
        // `SIM_SEEDS` seeds (default `CHANNEL_SUITE_DEFAULT_SEEDS`): mostly channel ops over
        // `#c0`-`#c4` while partitions and flaps split the mesh; every node converges to one
        // state that keeps the channel invariants (`run_once` checks them on every node).
        let cfg = SimConfig {
            workload: WorkloadConfig::channel_heavy(300),
            faults: FaultConfig {
                count: 10,
                crashes: false,
                clock_jumps: false,
                ..FaultConfig::default()
            },
            ..config("channel-heavy-partitions")
        };
        let seeds = seed_range_capped(CHANNEL_SUITE_DEFAULT_SEEDS);
        let (mut channel_events, mut partitions, mut final_channels) = (0, 0, 0);
        for seed in seeds.clone() {
            let r = run_seed(seed, &cfg);
            assert_eq!(r.hashes.len(), 4, "seed {seed}");
            channel_events += r
                .created
                .iter()
                .filter(|e| {
                    use ircu3_core::event::Payload;
                    matches!(
                        e.payload,
                        Payload::ChannelJoin { .. }
                            | Payload::ChannelMode { .. }
                            | Payload::ChannelKick { .. }
                    )
                })
                .count();
            partitions += r
                .faults
                .iter()
                .filter(|f| matches!(f.kind, FaultKind::Partition { .. }))
                .count();
            final_channels += usize::from(r.channels > 0);
        }
        if seeds.count() >= 20 {
            assert!(
                channel_events > 0 && partitions > 0,
                "{channel_events} {partitions}"
            );
            assert!(final_channels > 0, "no run ended with a channel");
        }
    }

    #[test]
    fn inject_ops_other_than_probe_are_still_generated() {
        // The skeleton refuses them, but the workload keeps generating them for later tasks.
        let cfg = config("mix");
        let ops = workload::generate(0, &cfg.node_names(), cfg.duration_ms, &cfg.workload);
        assert!(ops.iter().any(|o| matches!(o.op, InjectOp::Connect { .. })));
    }
}
