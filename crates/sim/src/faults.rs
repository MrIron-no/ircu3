//! Fault model: link faults, partitions, crashes and restarts, clock skew and jumps, and one-way drops.
//!
//! A run's faults are a seeded schedule of `FaultEvent`s generated up front, so a failing
//! schedule can be replayed with faults removed (`shrink`). `FaultPlayer` turns a schedule into
//! world operations at the right virtual times; ending effects (partition end, link up, restart)
//! are owned by the fault that started them, so removing one fault never strands another's state.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ircu3_node::config::NodeConfig;
use rand::seq::SliceRandom;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

use crate::net::{LinkKey, link_key};
use crate::world::World;

/// ChaCha stream for fault schedules; the world uses stream 0 and the workload stream 1, so the
/// three draw sequences are independent and removing a fault never changes the workload.
pub const FAULT_STREAM: u64 = 2;

/// ChaCha stream for one-way drop schedules ([`generate_one_way`]), kept apart from [`FAULT_STREAM`] so suites that
/// add them leave the other faults of a seed unchanged.
pub const ONE_WAY_STREAM: u64 = 3;

/// Partition duration bounds (inclusive).
pub const PARTITION_MS: (u64, u64) = (500, 5_000);
/// Link flap down-time bounds (inclusive).
pub const FLAP_DOWN_MS: (u64, u64) = (50, 2_000);
/// Crash to restart delay bounds (inclusive).
pub const RESTART_AFTER_MS: (u64, u64) = (500, 5_000);
/// Clock skew is set within `[-MAX_SKEW_MS, MAX_SKEW_MS]`.
pub const MAX_SKEW_MS: i64 = 500;
/// A clock jump moves a node's skew by up to this much either way.
pub const MAX_JUMP_MS: i64 = 200;
/// One-way drop duration bounds (inclusive).
pub const ONE_WAY_MS: (u64, u64) = (500, 6_000);

/// Which faults a schedule may contain, and how many.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultConfig {
    /// Number of faults in the schedule (0 = no faults).
    pub count: usize,
    pub partitions: bool,
    pub link_flaps: bool,
    pub crashes: bool,
    pub clock_skew: bool,
    pub clock_jumps: bool,
}

impl Default for FaultConfig {
    /// Eight faults of every kind.
    fn default() -> Self {
        FaultConfig {
            count: 8,
            partitions: true,
            link_flaps: true,
            crashes: true,
            clock_skew: true,
            clock_jumps: true,
        }
    }
}

impl FaultConfig {
    /// An empty schedule.
    pub fn none() -> FaultConfig {
        FaultConfig {
            count: 0,
            ..FaultConfig::default()
        }
    }

    /// `count` faults that never lose state on a flooding mesh: clock skew and clock jumps only.
    pub fn clocks_only(count: usize) -> FaultConfig {
        FaultConfig {
            count,
            partitions: false,
            link_flaps: false,
            crashes: false,
            clock_skew: true,
            clock_jumps: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultKind {
    /// Splits the nodes into 2 or 3 non-empty groups (sorted) for `duration_ms`.
    Partition {
        groups: Vec<Vec<String>>,
        duration_ms: u64,
    },
    /// The configured link `a`-`b` (`a < b`) goes down for `down_ms`.
    LinkFlap { a: String, b: String, down_ms: u64 },
    /// The node crashes (state discarded) and restarts with a new incarnation after
    /// `restart_after_ms`.
    Crash { node: String, restart_after_ms: u64 },
    /// Sets the node's wall-clock skew.
    ClockSkew { node: String, skew_ms: i64 },
    /// Moves the node's wall clock by `delta_ms` (skew += delta).
    ClockJump { node: String, delta_ms: i64 },
    /// Bytes `from` sends to `to` over their direct link are lost for `duration_ms` (`World::drop_one_way`); the
    /// other direction keeps flowing.
    OneWayDrop {
        from: String,
        to: String,
        duration_ms: u64,
    },
}

/// One fault, starting `at_ms` virtual milliseconds into the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultEvent {
    pub at_ms: u64,
    pub kind: FaultKind,
}

impl fmt::Display for FaultKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FaultKind::Partition {
                groups,
                duration_ms,
            } => {
                let groups: Vec<String> = groups
                    .iter()
                    .map(|g| format!("[{}]", g.join(" ")))
                    .collect();
                write!(f, "partition {} for {duration_ms}ms", groups.join(" | "))
            }
            FaultKind::LinkFlap { a, b, down_ms } => {
                write!(f, "link-flap {a}-{b} down {down_ms}ms")
            }
            FaultKind::Crash {
                node,
                restart_after_ms,
            } => write!(f, "crash {node}, restart after {restart_after_ms}ms"),
            FaultKind::ClockSkew { node, skew_ms } => write!(f, "skew {node} {skew_ms:+}ms"),
            FaultKind::ClockJump { node, delta_ms } => {
                write!(f, "clock-jump {node} {delta_ms:+}ms")
            }
            FaultKind::OneWayDrop {
                from,
                to,
                duration_ms,
            } => write!(f, "one-way {from}->{to} dropped for {duration_ms}ms"),
        }
    }
}

impl fmt::Display for FaultEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "t={}ms {}", self.at_ms, self.kind)
    }
}

/// One line per fault, each indented by two spaces; `  (no faults)` when empty.
pub fn format_schedule(schedule: &[FaultEvent]) -> String {
    if schedule.is_empty() {
        return "  (no faults)".to_string();
    }
    schedule
        .iter()
        .map(|f| format!("  {f}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Partition,
    LinkFlap,
    Crash,
    Skew,
    Jump,
}

/// The seeded fault schedule for a run, sorted by `at_ms` (ties keep generation order). Start
/// times are uniform in `[0, duration_ms)`. `nodes` and `links` name the topology.
pub fn generate(
    seed: u64,
    nodes: &[String],
    links: &[(String, String)],
    duration_ms: u64,
    config: &FaultConfig,
) -> Vec<FaultEvent> {
    let mut nodes: Vec<String> = nodes.to_vec();
    nodes.sort();
    nodes.dedup();
    let links: Vec<LinkKey> = links
        .iter()
        .map(|(a, b)| link_key(a, b))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut kinds = Vec::new();
    if config.partitions && nodes.len() >= 2 {
        kinds.push(Kind::Partition);
    }
    if config.link_flaps && !links.is_empty() {
        kinds.push(Kind::LinkFlap);
    }
    if !nodes.is_empty() {
        if config.crashes {
            kinds.push(Kind::Crash);
        }
        if config.clock_skew {
            kinds.push(Kind::Skew);
        }
        if config.clock_jumps {
            kinds.push(Kind::Jump);
        }
    }
    if kinds.is_empty() || duration_ms == 0 {
        return Vec::new();
    }
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    rng.set_stream(FAULT_STREAM);
    let mut schedule: Vec<FaultEvent> = (0..config.count)
        .map(|_| {
            let at_ms = rng.random_range(0..duration_ms);
            let kind = match kinds[rng.random_range(0..kinds.len())] {
                Kind::Partition => FaultKind::Partition {
                    groups: partition_groups(&mut rng, &nodes),
                    duration_ms: rng.random_range(PARTITION_MS.0..=PARTITION_MS.1),
                },
                Kind::LinkFlap => {
                    let (a, b) = links[rng.random_range(0..links.len())].clone();
                    FaultKind::LinkFlap {
                        a,
                        b,
                        down_ms: rng.random_range(FLAP_DOWN_MS.0..=FLAP_DOWN_MS.1),
                    }
                }
                Kind::Crash => FaultKind::Crash {
                    node: nodes[rng.random_range(0..nodes.len())].clone(),
                    restart_after_ms: rng.random_range(RESTART_AFTER_MS.0..=RESTART_AFTER_MS.1),
                },
                Kind::Skew => FaultKind::ClockSkew {
                    node: nodes[rng.random_range(0..nodes.len())].clone(),
                    skew_ms: rng.random_range(-MAX_SKEW_MS..=MAX_SKEW_MS),
                },
                Kind::Jump => FaultKind::ClockJump {
                    node: nodes[rng.random_range(0..nodes.len())].clone(),
                    delta_ms: rng.random_range(-MAX_JUMP_MS..=MAX_JUMP_MS),
                },
            };
            FaultEvent { at_ms, kind }
        })
        .collect();
    schedule.sort_by_key(|f| f.at_ms);
    schedule
}

/// `count` one-way drops (a random direction of a random link of `links`, for [`ONE_WAY_MS`]) starting uniformly in
/// `[0, duration_ms)`, sorted by start, from the seed's [`ONE_WAY_STREAM`]. Merge them into a [`generate`] schedule
/// to add asymmetric reachability to a suite without changing its other faults.
pub fn generate_one_way(
    seed: u64,
    links: &[(String, String)],
    duration_ms: u64,
    count: usize,
) -> Vec<FaultEvent> {
    let links: Vec<LinkKey> = links
        .iter()
        .map(|(a, b)| link_key(a, b))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if links.is_empty() || duration_ms == 0 {
        return Vec::new();
    }
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    rng.set_stream(ONE_WAY_STREAM);
    let mut schedule: Vec<FaultEvent> = (0..count)
        .map(|_| {
            let at_ms = rng.random_range(0..duration_ms);
            let (a, b) = links[rng.random_range(0..links.len())].clone();
            let (from, to) = if rng.random() { (a, b) } else { (b, a) };
            FaultEvent {
                at_ms,
                kind: FaultKind::OneWayDrop {
                    from,
                    to,
                    duration_ms: rng.random_range(ONE_WAY_MS.0..=ONE_WAY_MS.1),
                },
            }
        })
        .collect();
    schedule.sort_by_key(|f| f.at_ms);
    schedule
}

/// 2 or 3 non-empty groups (at most one per node) covering every node; each group sorted, groups
/// ordered by their first name.
fn partition_groups(rng: &mut ChaCha8Rng, nodes: &[String]) -> Vec<Vec<String>> {
    let k = rng.random_range(2..=3usize).min(nodes.len());
    let mut shuffled = nodes.to_vec();
    shuffled.shuffle(rng);
    // k-1 distinct cut points in 1..len split the shuffled list into k non-empty groups.
    let mut cuts = BTreeSet::new();
    while cuts.len() + 1 < k {
        cuts.insert(rng.random_range(1..shuffled.len()));
    }
    let mut groups = Vec::with_capacity(k);
    let mut start = 0;
    for cut in cuts.into_iter().chain([shuffled.len()]) {
        let mut g = shuffled[start..cut].to_vec();
        g.sort();
        groups.push(g);
        start = cut;
    }
    groups.sort();
    groups
}

/// Removes faults one at a time while `fails` still reports a failure, repeating passes until no
/// single fault can be removed (a 1-minimal schedule). `fails` must hold for `schedule` itself;
/// if it does not, the schedule is returned unchanged. Prints the minimal schedule to stderr.
pub fn shrink<F>(schedule: Vec<FaultEvent>, mut fails: F) -> Vec<FaultEvent>
where
    F: FnMut(&[FaultEvent]) -> bool,
{
    let original = schedule.len();
    let mut current = schedule;
    loop {
        let mut removed_any = false;
        let mut i = 0;
        while i < current.len() {
            let mut candidate = current.clone();
            candidate.remove(i);
            if fails(&candidate) {
                current = candidate;
                removed_any = true;
            } else {
                i += 1;
            }
        }
        if !removed_any {
            break;
        }
    }
    eprintln!(
        "shrunk fault schedule ({} of {original} faults):\n{}",
        current.len(),
        format_schedule(&current)
    );
    current
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Action {
    PartitionStart { id: usize, groups: Vec<Vec<String>> },
    PartitionEnd { id: usize },
    LinkDown { key: LinkKey },
    LinkUp { key: LinkKey },
    Crash { id: usize, node: String },
    Restart { id: usize, node: String },
    Skew { node: String, ms: i64 },
    Jump { node: String, ms: i64 },
    OneWayStart { from: String, to: String },
    OneWayEnd { from: String, to: String },
}

/// Plays a fault schedule into a `World`.
///
/// - A partition replaces any earlier one; its end heals only if it is still the current one.
/// - Overlapping flaps of one link keep it down until the last one ends.
/// - A crash of a node that is already down does nothing; only the crash that killed a node
///   restarts it.
/// - Overlapping one-way drops of one direction keep it dropped until the last one ends.
#[derive(Debug, Clone)]
pub struct FaultPlayer {
    /// `(at_ms, action)` sorted by time, ties in schedule order.
    actions: Vec<(u64, Action)>,
    next: usize,
    current_partition: Option<usize>,
    flaps: BTreeMap<LinkKey, u32>,
    crashed_by: BTreeMap<String, usize>,
    /// Active one-way drops per direction `(from, to)`.
    one_way: BTreeMap<(String, String), u32>,
}

impl FaultPlayer {
    pub fn new(schedule: &[FaultEvent]) -> FaultPlayer {
        let mut actions = Vec::new();
        for (id, f) in schedule.iter().enumerate() {
            let at = f.at_ms;
            match &f.kind {
                FaultKind::Partition {
                    groups,
                    duration_ms,
                } => {
                    actions.push((
                        at,
                        Action::PartitionStart {
                            id,
                            groups: groups.clone(),
                        },
                    ));
                    actions.push((at.saturating_add(*duration_ms), Action::PartitionEnd { id }));
                }
                FaultKind::LinkFlap { a, b, down_ms } => {
                    let key = link_key(a, b);
                    actions.push((at, Action::LinkDown { key: key.clone() }));
                    actions.push((at.saturating_add(*down_ms), Action::LinkUp { key }));
                }
                FaultKind::Crash {
                    node,
                    restart_after_ms,
                } => {
                    actions.push((
                        at,
                        Action::Crash {
                            id,
                            node: node.clone(),
                        },
                    ));
                    actions.push((
                        at.saturating_add(*restart_after_ms),
                        Action::Restart {
                            id,
                            node: node.clone(),
                        },
                    ));
                }
                FaultKind::ClockSkew { node, skew_ms } => actions.push((
                    at,
                    Action::Skew {
                        node: node.clone(),
                        ms: *skew_ms,
                    },
                )),
                FaultKind::ClockJump { node, delta_ms } => actions.push((
                    at,
                    Action::Jump {
                        node: node.clone(),
                        ms: *delta_ms,
                    },
                )),
                FaultKind::OneWayDrop {
                    from,
                    to,
                    duration_ms,
                } => {
                    actions.push((
                        at,
                        Action::OneWayStart {
                            from: from.clone(),
                            to: to.clone(),
                        },
                    ));
                    actions.push((
                        at.saturating_add(*duration_ms),
                        Action::OneWayEnd {
                            from: from.clone(),
                            to: to.clone(),
                        },
                    ));
                }
            }
        }
        // Stable: equal times keep schedule order.
        actions.sort_by_key(|(at, _)| *at);
        FaultPlayer {
            actions,
            next: 0,
            current_partition: None,
            flaps: BTreeMap::new(),
            crashed_by: BTreeMap::new(),
            one_way: BTreeMap::new(),
        }
    }

    /// Time of the next unplayed action.
    pub fn next_at_ms(&self) -> Option<u64> {
        self.actions.get(self.next).map(|(at, _)| *at)
    }

    /// Plays the next action. `configs` gives each node's restart config.
    pub fn play_next(&mut self, world: &mut World, configs: &BTreeMap<String, NodeConfig>) {
        let Some((_, action)) = self.actions.get(self.next).cloned() else {
            return;
        };
        self.next += 1;
        match action {
            Action::PartitionStart { id, groups } => {
                world.partition(&groups);
                self.current_partition = Some(id);
            }
            Action::PartitionEnd { id } => {
                if self.current_partition == Some(id) {
                    world.partition(&[]);
                    self.current_partition = None;
                }
            }
            Action::LinkDown { key } => {
                *self.flaps.entry(key.clone()).or_insert(0) += 1;
                world.link_down(&key.0, &key.1);
            }
            Action::LinkUp { key } => {
                let count = self.flaps.entry(key.clone()).or_insert(1);
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.flaps.remove(&key);
                    world.link_up(&key.0, &key.1);
                }
            }
            Action::Crash { id, node } => {
                if world.is_alive(&node) {
                    world.kill(&node);
                    self.crashed_by.insert(node, id);
                }
            }
            Action::Restart { id, node } => {
                if self.crashed_by.get(&node) == Some(&id) {
                    self.crashed_by.remove(&node);
                    world.restart(&node, restart_config(configs, &node));
                }
            }
            Action::Skew { node, ms } => world.set_skew(&node, ms),
            Action::Jump { node, ms } => world.jump_clock(&node, ms),
            Action::OneWayStart { from, to } => {
                *self.one_way.entry((from.clone(), to.clone())).or_insert(0) += 1;
                world.drop_one_way(&from, &to);
            }
            Action::OneWayEnd { from, to } => {
                let key = (from, to);
                let count = self.one_way.entry(key.clone()).or_insert(1);
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.one_way.remove(&key);
                    world.restore_one_way(&key.0, &key.1);
                }
            }
        }
    }

    /// Final heal: drops every unplayed action, unblocks every link (one-way drops included) and restarts every killed
    /// node in name order. Clock skews stay.
    pub fn finish(&mut self, world: &mut World, configs: &BTreeMap<String, NodeConfig>) {
        self.next = self.actions.len();
        self.current_partition = None;
        self.flaps.clear();
        self.crashed_by.clear();
        self.one_way.clear();
        world.heal();
        for name in world.node_names() {
            if !world.is_alive(&name) {
                world.restart(&name, restart_config(configs, &name));
            }
        }
    }
}

fn restart_config(configs: &BTreeMap<String, NodeConfig>, node: &str) -> NodeConfig {
    configs
        .get(node)
        .unwrap_or_else(|| panic!("no restart config for sim node {node:?}"))
        .clone()
}

#[cfg(test)]
mod tests {
    use ircu3_core::ids::ServerId;
    use ircu3_node::io::InjectOp;

    use super::*;
    use crate::world::node_specs;

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    fn mesh(n: &[&str]) -> (Vec<String>, Vec<(String, String)>) {
        let mut links = Vec::new();
        for (i, a) in n.iter().enumerate() {
            for b in &n[i + 1..] {
                links.push((a.to_string(), b.to_string()));
            }
        }
        (names(n), links)
    }

    fn sched(seed: u64, cfg: &FaultConfig) -> Vec<FaultEvent> {
        let (nodes, links) = mesh(&["a", "b", "c", "d", "e"]);
        generate(seed, &nodes, &links, 20_000, cfg)
    }

    #[test]
    fn schedule_is_seed_deterministic() {
        let cfg = FaultConfig {
            count: 40,
            ..FaultConfig::default()
        };
        for seed in 0..50 {
            assert_eq!(sched(seed, &cfg), sched(seed, &cfg), "seed {seed}");
        }
        assert_ne!(sched(1, &cfg), sched(2, &cfg));
    }

    #[test]
    fn schedule_respects_bounds_and_is_sorted() {
        let cfg = FaultConfig {
            count: 200,
            ..FaultConfig::default()
        };
        let all = names(&["a", "b", "c", "d", "e"]);
        let mut seen = BTreeSet::new();
        for seed in 0..20 {
            let s = sched(seed, &cfg);
            assert_eq!(s.len(), 200);
            assert!(s.windows(2).all(|w| w[0].at_ms <= w[1].at_ms));
            for f in &s {
                assert!(f.at_ms < 20_000);
                match &f.kind {
                    FaultKind::Partition {
                        groups,
                        duration_ms,
                    } => {
                        seen.insert("partition");
                        assert!((2..=3).contains(&groups.len()), "{f}");
                        assert!(groups.iter().all(|g| !g.is_empty()));
                        let mut flat: Vec<String> = groups.concat();
                        flat.sort();
                        assert_eq!(flat, all, "groups cover every node once: {f}");
                        assert!((PARTITION_MS.0..=PARTITION_MS.1).contains(duration_ms));
                    }
                    FaultKind::LinkFlap { a, b, down_ms } => {
                        seen.insert("flap");
                        assert!(a < b);
                        assert!((FLAP_DOWN_MS.0..=FLAP_DOWN_MS.1).contains(down_ms));
                    }
                    FaultKind::Crash {
                        node,
                        restart_after_ms,
                    } => {
                        seen.insert("crash");
                        assert!(all.contains(node));
                        assert!((500..=5_000).contains(restart_after_ms));
                    }
                    FaultKind::ClockSkew { skew_ms, .. } => {
                        seen.insert("skew");
                        assert!((-500..=500).contains(skew_ms));
                    }
                    FaultKind::ClockJump { delta_ms, .. } => {
                        seen.insert("jump");
                        assert!((-200..=200).contains(delta_ms));
                    }
                    FaultKind::OneWayDrop { .. } => {
                        panic!("only generate_one_way draws these: {f}")
                    }
                }
            }
        }
        assert_eq!(seen.len(), 5, "every kind generated: {seen:?}");
    }

    #[test]
    fn partitions_into_two_and_three_groups() {
        let cfg = FaultConfig {
            count: 100,
            partitions: true,
            ..FaultConfig::clocks_only(100)
        };
        let cfg = FaultConfig {
            clock_skew: false,
            clock_jumps: false,
            ..cfg
        };
        let sizes: BTreeSet<usize> = sched(4, &cfg)
            .iter()
            .map(|f| match &f.kind {
                FaultKind::Partition { groups, .. } => groups.len(),
                other => panic!("only partitions enabled: {other}"),
            })
            .collect();
        assert_eq!(sizes, BTreeSet::from([2, 3]));
        // Two nodes can only split two ways.
        let two = generate(0, &names(&["a", "b"]), &[], 1_000, &cfg);
        assert!(two.iter().all(|f| matches!(
            &f.kind,
            FaultKind::Partition { groups, .. } if groups.len() == 2
        )));
    }

    #[test]
    fn config_disables_kinds_and_none_is_empty() {
        assert!(sched(1, &FaultConfig::none()).is_empty());
        for f in sched(1, &FaultConfig::clocks_only(50)) {
            assert!(
                matches!(
                    f.kind,
                    FaultKind::ClockSkew { .. } | FaultKind::ClockJump { .. }
                ),
                "{f}"
            );
        }
        // No links: no flaps even when enabled.
        let cfg = FaultConfig {
            count: 50,
            partitions: false,
            crashes: false,
            clock_skew: false,
            clock_jumps: false,
            link_flaps: true,
        };
        assert!(generate(1, &names(&["a", "b"]), &[], 1_000, &cfg).is_empty());
        assert!(generate(1, &names(&["a"]), &[], 0, &FaultConfig::default()).is_empty());
    }

    #[test]
    fn shrinker_reduces_to_single_culprit() {
        let cfg = FaultConfig {
            count: 30,
            ..FaultConfig::default()
        };
        for seed in 0..10 {
            let schedule = sched(seed, &cfg);
            let culprit = schedule[17].clone();
            let mut calls = 0;
            let shrunk = shrink(schedule, |s| {
                calls += 1;
                s.contains(&culprit)
            });
            assert_eq!(shrunk, vec![culprit], "seed {seed}");
            assert!(calls <= 30 + 1, "one pass plus a confirming pass: {calls}");
        }
    }

    #[test]
    fn shrinker_keeps_every_fault_a_failure_needs() {
        let schedule = sched(3, &FaultConfig::default());
        let (x, y) = (schedule[1].clone(), schedule[6].clone());
        let shrunk = shrink(schedule, |s| s.contains(&x) && s.contains(&y));
        assert_eq!(shrunk, vec![x, y], "order preserved");
    }

    #[test]
    fn shrinker_leaves_passing_schedule_and_empties_unconditional_failure() {
        let schedule = sched(5, &FaultConfig::default());
        assert_eq!(shrink(schedule.clone(), |_| false), schedule);
        assert!(shrink(schedule, |_| true).is_empty());
    }

    #[test]
    fn display_is_readable() {
        let f = FaultEvent {
            at_ms: 1_234,
            kind: FaultKind::Partition {
                groups: vec![names(&["a"]), names(&["b", "c"])],
                duration_ms: 2_000,
            },
        };
        assert_eq!(f.to_string(), "t=1234ms partition [a] | [b c] for 2000ms");
        let jump = FaultEvent {
            at_ms: 5,
            kind: FaultKind::ClockJump {
                node: "c".into(),
                delta_ms: -150,
            },
        };
        assert_eq!(jump.to_string(), "t=5ms clock-jump c -150ms");
        assert_eq!(
            format_schedule(&[f, jump]),
            "  t=1234ms partition [a] | [b c] for 2000ms\n  t=5ms clock-jump c -150ms"
        );
        assert_eq!(format_schedule(&[]), "  (no faults)");
    }

    // ---- FaultPlayer ----

    fn world3() -> (World, BTreeMap<String, NodeConfig>) {
        let members: Vec<(String, ServerId)> = names(&["a", "b", "c"])
            .into_iter()
            .zip(1u32..)
            .map(|(n, i)| (n, ServerId(i)))
            .collect();
        let (_, links) = mesh(&["a", "b", "c"]);
        let specs = node_specs(&members, &links);
        let configs = specs
            .iter()
            .map(|s| (s.name.clone(), s.config.clone()))
            .collect();
        (World::new(0, specs, links), configs)
    }

    fn play_until(p: &mut FaultPlayer, w: &mut World, c: &BTreeMap<String, NodeConfig>, ms: u64) {
        while let Some(at) = p.next_at_ms()
            && at <= ms
        {
            w.run_until(at * 1_000_000);
            p.play_next(w, c);
        }
        w.run_until(ms * 1_000_000);
    }

    fn up_links(w: &World, n: &str) -> usize {
        w.snapshot(n)
            .expect("alive")
            .links
            .iter()
            .filter(|l| l.established)
            .count()
    }

    fn flap(at_ms: u64, down_ms: u64) -> FaultEvent {
        FaultEvent {
            at_ms,
            kind: FaultKind::LinkFlap {
                a: "a".into(),
                b: "b".into(),
                down_ms,
            },
        }
    }

    #[test]
    fn overlapping_flaps_keep_link_down_until_last_ends() {
        let (mut w, c) = world3();
        let mut p = FaultPlayer::new(&[flap(100, 500), flap(300, 1_000)]);
        play_until(&mut p, &mut w, &c, 700);
        assert_eq!(
            up_links(&w, "a"),
            1,
            "a-b still down after the first flap ends"
        );
        play_until(&mut p, &mut w, &c, 1_400);
        assert_eq!(up_links(&w, "a"), 2);
        assert_eq!(p.next_at_ms(), None);
    }

    #[test]
    fn one_way_schedules_are_seeded_bounded_and_on_configured_links() {
        let (_, links) = mesh(&["a", "b", "c"]);
        let s = generate_one_way(7, &links, 10_000, 50);
        assert_eq!(s, generate_one_way(7, &links, 10_000, 50));
        assert_ne!(s, generate_one_way(8, &links, 10_000, 50));
        assert_eq!(s.len(), 50);
        assert!(s.windows(2).all(|w| w[0].at_ms <= w[1].at_ms));
        let mut directions = BTreeSet::new();
        for f in &s {
            assert!(f.at_ms < 10_000);
            let FaultKind::OneWayDrop {
                from,
                to,
                duration_ms,
            } = &f.kind
            else {
                panic!("{f}");
            };
            assert!((ONE_WAY_MS.0..=ONE_WAY_MS.1).contains(duration_ms));
            assert!(links.contains(&link_key(from, to)), "{f}");
            assert_ne!(from, to);
            directions.insert((from.clone(), to.clone()));
        }
        assert_eq!(directions.len(), 6, "both directions of every link");
        assert!(generate_one_way(7, &[], 10_000, 5).is_empty());
        assert!(generate_one_way(7, &links, 0, 5).is_empty());
        let f = FaultEvent {
            at_ms: 3,
            kind: FaultKind::OneWayDrop {
                from: "a".into(),
                to: "b".into(),
                duration_ms: 900,
            },
        };
        assert_eq!(f.to_string(), "t=3ms one-way a->b dropped for 900ms");
    }

    #[test]
    fn overlapping_one_way_drops_last_until_the_last_ends_and_finish_clears_them() {
        let (mut w, c) = world3();
        let drop = |at_ms, from: &str, to: &str, duration_ms| FaultEvent {
            at_ms,
            kind: FaultKind::OneWayDrop {
                from: from.into(),
                to: to.into(),
                duration_ms,
            },
        };
        let mut p = FaultPlayer::new(&[
            drop(100, "a", "b", 500),
            drop(300, "a", "b", 1_000),
            drop(400, "c", "a", 5_000),
        ]);
        play_until(&mut p, &mut w, &c, 200);
        assert!(w.one_way_dropped("a", "b"));
        assert!(!w.one_way_dropped("b", "a"));
        play_until(&mut p, &mut w, &c, 700);
        assert!(w.one_way_dropped("a", "b"), "the second drop still holds");
        play_until(&mut p, &mut w, &c, 1_400);
        assert!(!w.one_way_dropped("a", "b"));
        assert!(w.one_way_dropped("c", "a"));
        p.finish(&mut w, &c);
        assert!(!w.one_way_dropped("c", "a"));
        assert_eq!(p.next_at_ms(), None);
    }

    #[test]
    fn later_partition_replaces_earlier_and_outlives_its_end() {
        let (mut w, c) = world3();
        let part = |at_ms, group: &str, duration_ms| FaultEvent {
            at_ms,
            kind: FaultKind::Partition {
                groups: vec![names(&[group])],
                duration_ms,
            },
        };
        let mut p = FaultPlayer::new(&[part(100, "a", 1_000), part(500, "c", 2_000)]);
        play_until(&mut p, &mut w, &c, 200);
        assert_eq!(up_links(&w, "a"), 0);
        play_until(&mut p, &mut w, &c, 1_200);
        assert_eq!(up_links(&w, "a"), 1, "only c is cut off now");
        assert_eq!(
            up_links(&w, "c"),
            0,
            "the first end did not heal the second"
        );
        play_until(&mut p, &mut w, &c, 2_600);
        assert_eq!(up_links(&w, "c"), 2);
    }

    #[test]
    fn crash_restarts_only_by_the_crash_that_killed() {
        let (mut w, c) = world3();
        let crash = |at_ms, restart_after_ms| FaultEvent {
            at_ms,
            kind: FaultKind::Crash {
                node: "b".into(),
                restart_after_ms,
            },
        };
        let mut p = FaultPlayer::new(&[crash(100, 2_000), crash(500, 500)]);
        play_until(&mut p, &mut w, &c, 1_500);
        assert!(
            !w.is_alive("b"),
            "the second crash hit a dead node and owns no restart"
        );
        play_until(&mut p, &mut w, &c, 2_200);
        assert!(w.is_alive("b"));
        assert!(w.snapshot("b").expect("alive").incarnation.0 > World::START_WALL_MS);
    }

    #[test]
    fn clock_faults_set_and_shift_skew() {
        let (mut w, c) = world3();
        let mut p = FaultPlayer::new(&[
            FaultEvent {
                at_ms: 10,
                kind: FaultKind::ClockSkew {
                    node: "a".into(),
                    skew_ms: 300,
                },
            },
            FaultEvent {
                at_ms: 20,
                kind: FaultKind::ClockJump {
                    node: "a".into(),
                    delta_ms: -100,
                },
            },
        ]);
        play_until(&mut p, &mut w, &c, 1_000);
        assert_eq!(
            w.node_time("a").expect("known").wall_ms,
            w.now().wall_ms + 200
        );
    }

    #[test]
    fn finish_heals_restarts_and_drops_pending_actions() {
        let (mut w, c) = world3();
        let mut p = FaultPlayer::new(&[
            FaultEvent {
                at_ms: 10,
                kind: FaultKind::Crash {
                    node: "c".into(),
                    restart_after_ms: 5_000,
                },
            },
            FaultEvent {
                at_ms: 20,
                kind: FaultKind::Partition {
                    groups: vec![names(&["a"])],
                    duration_ms: 5_000,
                },
            },
            flap(30, 5_000),
        ]);
        play_until(&mut p, &mut w, &c, 100);
        assert!(!w.is_alive("c"));
        p.finish(&mut w, &c);
        assert_eq!(p.next_at_ms(), None);
        assert!(w.is_alive("c"));
        assert!(w.run_until_quiet(60_000_000_000));
        for n in ["a", "b", "c"] {
            assert_eq!(up_links(&w, n), 2, "{n}");
        }
        w.inject("a", InjectOp::Probe { value: 1 }).expect("known");
        assert!(w.run_until_quiet(60_000_000_000));
        assert!(
            w.snapshot("c")
                .expect("alive")
                .state
                .probes
                .iter()
                .any(|&(_, v)| v == 1)
        );
    }
}
