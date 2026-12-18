//! Property tests: reference folds, convergence, compaction schedules and snapshots.

use proptest::prelude::*;

use super::*;

type Spec = (usize, u64, u8, u8, u8);

fn arb_specs() -> impl Strategy<Value = Vec<Spec>> {
    proptest::collection::vec((0usize..4, 0u64..4, 0u8..6, 0u8..5, 0u8..4), 1..60)
}

const NICKS: [&str; 4] = ["alice", "Alice", "[bob]", "{bob}"];

const ORIGINS: [OriginId; 4] = [
    A,
    X,
    C,
    OriginId {
        server: ServerId(1),
        incarnation: Incarnation(2),
    },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fences {
    /// Kinds 4 and 5 become ActivateRules and ServerRestarted.
    None,
    /// Arbitrary Exclude/Readmit contents; per-origin clocks (stamps need not be causal).
    Arbitrary,
    /// One global clock in generation order; a fence's stamp exceeds every earlier stamp and
    /// it only covers events generated before it (H3, as in a correct run).
    Causal,
}

/// Valid per-origin streams (seq from 1, stamps strictly increasing per origin).
fn build_events(specs: &[Spec], fences: Fences) -> Vec<Event> {
    let mut next: BTreeMap<usize, (u64, u64, u32)> = BTreeMap::new();
    let mut global = 0u64;
    let mut out: Vec<Event> = Vec::new();
    for &(oi, dw, kind, a, b) in specs {
        let is_fence = fences != Fences::None && (kind == 4 || kind == 5);
        let (seq, wall, counter) = next.entry(oi).or_insert((0, 0, 0));
        *seq += 1;
        if fences == Fences::Causal {
            global += dw + u64::from(is_fence);
            if global == *wall && *seq > 1 {
                *counter += 1;
            } else {
                *counter = 0;
            }
            *wall = global;
        } else {
            *wall += dw + 1;
        }
        let target = ORIGINS[a as usize % 4];
        let generated = out.iter().filter(|e| e.origin == target).count() as u64;
        let limit = |n: u64| {
            if fences == Fences::Causal {
                n.min(generated)
            } else {
                n
            }
        };
        let s = a as u128 % 5;
        let payload = match kind {
            0 => Payload::Probe { value: a as u64 },
            1 => Payload::UserConnect {
                session: sid(s),
                nick: NICKS[b as usize % 4].into(),
                ident: "i".into(),
                host: "h".into(),
            },
            2 => Payload::NickChange {
                session: sid(s),
                nick: NICKS[b as usize % 4].into(),
            },
            3 => Payload::UserQuit {
                session: sid(s),
                reason: "q".into(),
            },
            4 if is_fence => Payload::Exclude {
                origin: target,
                cutoff_seq: limit(b as u64),
                votes: (a % 3) as u16,
                lowest_hub: ServerId(b as u32),
            },
            5 if is_fence => Payload::Readmit {
                origin: target,
                from_seq: b as u64,
                to_seq: limit(b as u64 + a as u64),
            },
            4 => Payload::ActivateRules { version: 2 },
            _ => Payload::ServerRestarted {
                server: ServerId(1),
                old_incarnation: Incarnation(1),
            },
        };
        let mut e = ev(ORIGINS[oi], *seq, *wall, payload);
        e.stamp.counter = *counter;
        out.push(e);
    }
    out
}

proptest! {
    #[test]
    fn state_equals_reference_fold_after_every_insert(
        specs in arb_specs(),
        picks in proptest::collection::vec(any::<u16>(), 0..120),
    ) {
        let events = build_events(&specs, Fences::None);
        let mut log = Log::with_checkpoint_every(State::new(), 3);
        let mut held: Vec<Event> = Vec::new();
        let mut pending = events.clone();
        let mut picks = picks.into_iter();
        while !pending.is_empty() {
            let pick = picks.next().map_or(0, |p| p as usize);
            let i = pick % pending.len();
            let e = pending[i].clone();
            if held.iter().any(|h| h.id() == e.id()) {
                prop_assert_eq!(log.insert(e), InsertOutcome::Duplicate);
                pending.remove(i);
                continue;
            }
            let outcome = log.insert(e.clone());
            prop_assert!(
                matches!(outcome, InsertOutcome::Applied | InsertOutcome::Rewound { .. }),
                "{:?}", outcome
            );
            held.push(e);
            // Keep some delivered events pending so they arrive again as duplicates.
            if pick % 3 != 0 {
                pending.remove(i);
            }
            prop_assert_eq!(log.state(), &fold_sorted(&State::new(), &held));
            check_invariants(&log);
        }
    }

    /// Compaction at a legal watermark (below every pending stamp), then late inserts above it:
    /// the state is always the reference fold, with checkpoints every 3 applies.
    #[test]
    fn compact_then_insert_late_matches_reference_fold(
        specs in arb_specs(),
        seed in any::<u64>(),
    ) {
        let events = build_events(&specs, Fences::None);
        let mut rng = Rng(seed);
        let order = shuffled(&events, &mut rng, 8);
        let mut log = Log::with_checkpoint_every(State::new(), 3);
        for (i, e) in order.iter().enumerate() {
            let outcome = log.insert(e.clone());
            prop_assert!(
                matches!(outcome, InsertOutcome::Applied | InsertOutcome::Rewound { .. }),
                "{:?}", outcome
            );
            let bound = order[i + 1..].iter().map(|e| e.stamp).min();
            maybe_compact(&mut log, bound, &mut rng);
            prop_assert_eq!(log.state(), &fold_sorted(&State::new(), &order[..=i]));
            check_invariants(&log);
        }
    }

    #[test]
    fn fences_converge_for_any_order_and_keep_invariants(
        specs in arb_specs(),
        rot in 0usize..60,
    ) {
        let events = build_events(&specs, Fences::Arbitrary);
        let mut forward = Log::with_checkpoint_every(State::new(), 3);
        for e in &events {
            let out = forward.insert(e.clone());
            prop_assert!(
                !matches!(out, InsertOutcome::BelowBase | InsertOutcome::BaseConflict { .. }),
                "{:?}", out
            );
            check_invariants(&forward);
        }
        let mut backward = Log::with_checkpoint_every(State::new(), 3);
        let n = events.len();
        for i in 0..n {
            backward.insert(events[(n - 1 - i + rot) % n].clone());
            check_invariants(&backward);
        }
        prop_assert_eq!(forward.hash(), backward.hash());
        prop_assert_eq!(forward.stall(), backward.stall());
        prop_assert_eq!(&forward.index, &backward.index);
        prop_assert_eq!(&forward.inert, &backward.inert);
    }

    /// Item 7 of §7.10.7: compaction at any watermark keeps the state (no exemptions).
    #[test]
    fn compaction_preserves_state_and_invariants(
        specs in arb_specs(),
        cut in 0u64..200,
        archive in any::<bool>(),
    ) {
        let events = build_events(&specs, Fences::Causal);
        let mut log = Log::with_checkpoint_every(State::new(), 3);
        for e in &events {
            log.insert(e.clone());
        }
        let state = log.state().clone();
        let before_len = log.uncompacted_len();
        let watermark = Stamp {
            wall_ms: cut,
            counter: 0,
            server: ServerId(0),
            incarnation: Incarnation(0),
        };
        check_invariants(&log);
        let folded = log.compact(watermark, archive);
        prop_assert_eq!(log.state(), &state);
        prop_assert_eq!(log.uncompacted_len() + folded, before_len);
        prop_assert_eq!(log.archive_len(), if archive { folded } else { 0 });
        check_invariants(&log);
    }

    /// Item 3 of §7.10.7: two insertion orders with two random legal compaction schedules end
    /// equal to each other and to an uncompacted log.
    #[test]
    fn compaction_schedule_independent(
        specs in arb_specs(),
        seeds in any::<[u64; 2]>(),
    ) {
        // Causal: a Readmit only covers events created before it (as in a correct run); with
        // arbitrary ranges a Readmit can key seq s+1 before seq s, breaking per-origin FIFO and
        // the contiguous `base_seq` coverage `contains` relies on.
        let events = build_events(&specs, Fences::Causal);
        let mut twin = Log::new(State::new());
        insert_all(&mut twin, &events);
        let mut logs = Vec::new();
        for seed in seeds {
            let mut rng = Rng(seed);
            let order = shuffled(&events, &mut rng, 12);
            let bounds = legal_bounds(&order);
            let mut log = Log::with_checkpoint_every(State::new(), 3);
            for (i, e) in order.iter().enumerate() {
                let outcome = log.insert(e.clone());
                prop_assert!(
                    !matches!(outcome, InsertOutcome::BelowBase | InsertOutcome::BaseConflict { .. }),
                    "{:?}", outcome
                );
                maybe_compact(&mut log, bounds[i + 1], &mut rng);
                check_invariants(&log);
            }
            logs.push(log);
        }
        for log in &logs {
            assert_same_resolution(log, &twin)?;
        }
    }

    /// Item 4 of §7.10.7: a snapshot of a log after any legal compaction loads to the same log,
    /// and both stay equal while the remaining events arrive.
    #[test]
    fn snapshot_roundtrip_after_any_compaction(
        specs in arb_specs(),
        seed in any::<u64>(),
        at in any::<prop::sample::Index>(),
    ) {
        // Causal: a Readmit only covers events created before it (as in a correct run); with
        // arbitrary ranges a Readmit can key seq s+1 before seq s, breaking per-origin FIFO and
        // the contiguous `base_seq` coverage `contains` relies on.
        let events = build_events(&specs, Fences::Causal);
        let mut rng = Rng(seed);
        let order = shuffled(&events, &mut rng, 12);
        let bounds = legal_bounds(&order);
        let m = at.index(order.len() + 1);
        let mut log = Log::with_checkpoint_every(State::new(), 3);
        for (i, e) in order[..m].iter().enumerate() {
            log.insert(e.clone());
            maybe_compact(&mut log, bounds[i + 1], &mut rng);
        }
        let loaded = Log::from_snapshot(
            log.base_state().clone(),
            log.base_frontier(),
            log.base_seq().clone(),
            log.base_fences(),
            log.snapshot_events(),
        );
        prop_assert!(loaded.is_ok(), "{:?}", loaded);
        let mut loaded = loaded.expect("checked");
        check_invariants(&loaded);
        prop_assert_eq!(loaded.hash(), log.hash());
        prop_assert_eq!(&loaded.fences.closed, &log.fences.closed);
        prop_assert_eq!(&loaded.inert, &log.inert);
        prop_assert_eq!(loaded.stall(), log.stall());
        for e in &order[m..] {
            let a = log.insert(e.clone());
            let b = loaded.insert(e.clone());
            prop_assert!(
                !matches!(a, InsertOutcome::BelowBase | InsertOutcome::BaseConflict { .. }),
                "{:?}", a
            );
            prop_assert_eq!(log.hash(), loaded.hash(), "{:?} / {:?}", a, b);
        }
        check_invariants(&loaded);
    }
}

/// Coverage floor for the compaction proptests: over a fixed sample of the same pipeline
/// (`Fences::Causal`, `shuffled`, `legal_bounds`, `maybe_compact`), compaction folds fences into
/// `base_fences` and folds entries while a stall is pending mid-run. If the generator degrades,
/// this fails instead of the proptests passing vacuously.
#[test]
fn compaction_schedules_fold_fences_and_compact_while_stalled() {
    let mut rng = Rng(0x00c0_ffee);
    let (mut runs_with_folded_fences, mut stalled_compactions) = (0u32, 0u32);
    for _ in 0..200 {
        let n = 1 + rng.below(59);
        let specs: Vec<Spec> = (0..n)
            .map(|_| {
                (
                    rng.below(4) as usize,
                    rng.below(4),
                    rng.below(6) as u8,
                    rng.below(5) as u8,
                    rng.below(4) as u8,
                )
            })
            .collect();
        let events = build_events(&specs, Fences::Causal);
        let order = shuffled(&events, &mut rng, 12);
        let bounds = legal_bounds(&order);
        let mut log = Log::with_checkpoint_every(State::new(), 3);
        for (i, e) in order.iter().enumerate() {
            log.insert(e.clone());
            let stalled = log.stall().is_some();
            let held = log.uncompacted_len();
            maybe_compact(&mut log, bounds[i + 1], &mut rng);
            check_invariants(&log);
            if stalled && i + 1 < order.len() && log.uncompacted_len() < held {
                stalled_compactions += 1;
            }
        }
        if log.base_fences_len() > 0 {
            runs_with_folded_fences += 1;
        }
    }
    assert!(
        runs_with_folded_fences >= 50,
        "runs with folded fences: {runs_with_folded_fences}"
    );
    assert!(
        stalled_compactions >= 3,
        "compactions while stalled: {stalled_compactions}"
    );
}

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A random insertion order, roughly by wall time: each event's wall is jittered by
/// `0..jitter` (so legal compactions are frequent, yet late arrivals are common).
fn shuffled(events: &[Event], rng: &mut Rng, jitter: u64) -> Vec<Event> {
    let mut keyed: Vec<(u64, u64, Event)> = events
        .iter()
        .map(|e| (e.stamp.wall_ms + rng.below(jitter), rng.next(), e.clone()))
        .collect();
    keyed.sort_by_key(|(w, tie, _)| (*w, *tie));
    keyed.into_iter().map(|(_, _, e)| e).collect()
}

/// Placement and inertness of every held event.
fn statuses(log: &Log) -> BTreeMap<EventId, (Option<OrderKey>, bool)> {
    log.index
        .iter()
        .map(|(id, k)| (*id, (*k, log.inert.contains(id))))
        .collect()
}

/// `bounds[i]`: compaction after the first `i` inserts of `order` is legal at any W strictly
/// below it (`None` = no bound). W must be below every pending stamp, and below every key whose
/// event changes placement or inertness at any later point of the insertion order (computed on
/// uncompacted shadow logs). This is the guarantee §6.6 gives a node: nothing at or below W can
/// still arrive or move.
fn legal_bounds(order: &[Event]) -> Vec<Option<Stamp>> {
    let mut shadow = Log::new(State::new());
    let mut snaps = vec![statuses(&shadow)];
    for e in order {
        shadow.insert(e.clone());
        snaps.push(statuses(&shadow));
    }
    let mut bounds = Vec::with_capacity(snaps.len());
    for i in 0..snaps.len() {
        let mut bound: Option<Stamp> = order[i..].iter().map(|e| e.stamp).min();
        let mut lower_to = |k: Option<OrderKey>| {
            if let Some(k) = k {
                bound = Some(bound.map_or(k.stamp, |b| b.min(k.stamp)));
            }
        };
        for later in &snaps[i + 1..] {
            for (id, now) in later {
                let then = snaps[i].get(id);
                if then != Some(now) {
                    lower_to(now.0);
                    lower_to(then.and_then(|t| t.0));
                }
            }
        }
        bounds.push(bound);
    }
    bounds
}

/// Compacts at a random entry key stamp below `bound` (and above the base frontier), sometimes.
/// Watermarks are entry stamps, as a node's would be, so the stall cap stays comparable with an
/// uncompacted log.
fn maybe_compact(log: &mut Log, bound: Option<Stamp>, rng: &mut Rng) {
    if rng.below(3) != 0 {
        return;
    }
    let legal: Vec<Stamp> = log
        .entries
        .keys()
        .map(|k| k.stamp)
        .filter(|s| *s > log.base_frontier && bound.is_none_or(|b| *s < b))
        .collect();
    if legal.is_empty() {
        return;
    }
    let w = legal[rng.below(legal.len() as u64) as usize];
    let archive = rng.below(2) == 0;
    log.compact(w, archive);
}

/// Inert status of a fence as the log tracks it (held or in `base_fences`).
fn inert_status(log: &Log, id: EventId) -> Option<bool> {
    (log.index.contains_key(&id) || log.base_fences.contains_key(&id))
        .then(|| log.inert.contains(&id))
}

fn assert_same_resolution(log: &Log, twin: &Log) -> Result<(), TestCaseError> {
    prop_assert_eq!(log.hash(), twin.hash());
    prop_assert_eq!(log.stall(), twin.stall());
    for o in ORIGINS {
        prop_assert_eq!(log.effective_cutoff(o), twin.effective_cutoff(o));
        prop_assert_eq!(log.readmit_horizon(o), twin.readmit_horizon(o));
    }
    for e in twin.all_events().iter().filter(|e| e.is_fence()) {
        prop_assert_eq!(
            inert_status(log, e.id()),
            Some(twin.inert.contains(&e.id())),
            "inert {:?}",
            e.id()
        );
    }
    prop_assert_eq!(log.counters().resolution_drift, 0);
    Ok(())
}
