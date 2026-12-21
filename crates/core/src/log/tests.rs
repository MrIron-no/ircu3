//! Unit tests of the ordered log.

mod amendment;
mod branch;
mod props;

use std::collections::BTreeMap;

use super::*;
use crate::apply::apply;
use crate::event::Payload;
use crate::ids::{Generation, Incarnation, ServerId, SessionId};
use crate::rules;

const A: OriginId = OriginId {
    server: ServerId(1),
    incarnation: Incarnation(1),
};
const X: OriginId = OriginId {
    server: ServerId(2),
    incarnation: Incarnation(1),
};
const C: OriginId = OriginId {
    server: ServerId(3),
    incarnation: Incarnation(1),
};
const D: OriginId = OriginId {
    server: ServerId(4),
    incarnation: Incarnation(1),
};

fn st(o: OriginId, wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: o.server,
        incarnation: o.incarnation,
    }
}

fn key(o: OriginId, wall_ms: u64, sub: u64) -> OrderKey {
    OrderKey::new(st(o, wall_ms), sub)
}

fn ev(o: OriginId, seq: u64, wall_ms: u64, payload: Payload) -> Event {
    let session = match &payload {
        Payload::UserConnect { session, .. }
        | Payload::NickChange { session, .. }
        | Payload::UserQuit { session, .. } => Some((*session, Generation(0))),
        _ => None,
    };
    Event {
        origin: o,
        seq,
        stamp: st(o, wall_ms),
        session,
        payload,
    }
}

fn probe(o: OriginId, seq: u64, wall_ms: u64) -> Event {
    ev(o, seq, wall_ms, Payload::Probe { value: seq })
}

fn sid(n: u128) -> SessionId {
    SessionId(0x0123_4567_89ab_cdef_0000_0000_0000_0000 | (n << 64) | n)
}

fn connect(o: OriginId, seq: u64, wall_ms: u64, session: u128, nick: &str) -> Event {
    ev(
        o,
        seq,
        wall_ms,
        Payload::UserConnect {
            session: sid(session),
            nick: nick.into(),
            ident: "id".into(),
            host: "h".into(),
        },
    )
}

fn activate(o: OriginId, seq: u64, wall_ms: u64, version: u16) -> Event {
    ev(o, seq, wall_ms, Payload::ActivateRules { version })
}

#[allow(clippy::too_many_arguments)]
fn exclude(
    by: OriginId,
    seq: u64,
    wall_ms: u64,
    target: OriginId,
    cutoff_seq: u64,
    votes: u16,
    lowest_hub: u32,
) -> Event {
    ev(
        by,
        seq,
        wall_ms,
        Payload::Exclude {
            origin: target,
            cutoff_seq,
            votes,
            lowest_hub: ServerId(lowest_hub),
        },
    )
}

fn readmit(by: OriginId, seq: u64, wall_ms: u64, target: OriginId, from: u64, to: u64) -> Event {
    ev(
        by,
        seq,
        wall_ms,
        Payload::Readmit {
            origin: target,
            from_seq: from,
            to_seq: to,
        },
    )
}

/// Reference model: apply every event in the given order, from `base`.
fn fold_in_order(base: &State, events: &[&Event]) -> State {
    let mut s = base.clone();
    for e in events {
        apply(&mut s, e);
    }
    s
}

/// Reference model without fences: sort by own stamp and fold.
fn fold_sorted(base: &State, events: &[Event]) -> State {
    let mut sorted: Vec<&Event> = events.iter().collect();
    sorted.sort_by_key(|e| e.order_key());
    fold_in_order(base, &sorted)
}

/// Recomputes everything the log caches from (base, base_fences, held events) and compares:
/// resolution, placements, stall, every checkpoint, and the current state as a fold from the base.
fn check_invariants(log: &Log) {
    let fresh = log.resolve_all(None).expect("resolves");
    assert_eq!(fresh.seg_starts, log.seg_starts, "segment starts");
    let view = log.view();
    for (i, r) in fresh.segs.iter().enumerate() {
        assert_eq!(r.closed, view.res(i).closed, "closed (segment {i})");
        assert_eq!(r.readmits, view.res(i).readmits, "readmits (segment {i})");
    }
    assert_eq!(fresh.inert, log.inert, "inert");
    assert_eq!(fresh.branch, log.branch, "branch resolution");
    assert_eq!(log.counters.resolution_drift, 0, "resolution drift");
    assert_eq!(log.hash(), log.current.hash(), "memoised state hash");
    let current = &log.current;
    assert!(current.user_index.follows(&current.users), "user index");
    for (id, e) in &log.base_fences {
        assert!(
            e.is_fence() || e.is_branch_fence(),
            "base_fences holds a non-fence {id:?}"
        );
        // A folded branch fence may be ahead of its origin's base (`compact`).
        assert!(
            e.is_branch_fence() || log.base_seq.get(&id.0).is_some_and(|s| *s >= id.1),
            "base_fences {id:?} covered by base_seq"
        );
        assert!(
            !log.index.contains_key(id),
            "base fence {id:?} not also held"
        );
        // Every effective folded Exclude is reflected in the base exclusions.
        if let Payload::Exclude {
            origin, cutoff_seq, ..
        } = e.payload
            && !log.inert.contains(id)
        {
            let b = log.base.excluded.get(&origin);
            assert!(
                b.is_some_and(|b| b.cutoff_seq <= cutoff_seq),
                "effective folded {id:?} reflected in base.excluded[{origin:?}]: {b:?}"
            );
        }
    }
    let place = |e: &Event| log.branch.place(e, view.natural(e));
    for (k, e) in &log.entries {
        assert_eq!(log.index.get(&e.id()), Some(&Some(*k)), "index of {k:?}");
        assert_eq!(place(e), Slot::Key(*k), "placement");
        assert!(k.stamp > log.base_frontier, "placed key above base");
    }
    for (id, e) in &log.unplaced {
        assert_eq!(log.index.get(id), Some(&None));
        assert_eq!(place(e), Slot::Unplaced);
    }
    for (id, e) in &log.aside {
        assert_eq!(log.index.get(id), Some(&None));
        assert!(matches!(place(e), Slot::Foreign | Slot::Subsumed));
    }
    assert!(log.aside.len() <= log.aside_cap, "foreign hold bound");
    assert_eq!(
        log.index.len(),
        log.entries.len() + log.unplaced.len() + log.aside.len()
    );
    let stall = log.compute_stall();
    assert_eq!(stall, log.fences.stall, "stall");
    let stall_key = log.stop_key();
    let mut s = log.base.clone();
    let mut last = None;
    for (k, e) in &log.entries {
        if stall_key.is_some_and(|sk| *k >= sk) {
            break;
        }
        log.apply_entry(&mut s, e);
        last = Some(*k);
        if let Some(cp) = log.checkpoints.get(k) {
            assert_eq!(cp, &s, "checkpoint at {k:?}");
        }
    }
    assert_eq!(
        log.applied_upto.filter(|a| log.entries.contains_key(a)),
        last
    );
    assert_eq!(&s, log.state(), "state equals fold over placed entries");
    assert!(
        log.checkpoints
            .keys()
            .all(|k| stall_key.is_none_or(|sk| *k < sk) && log.entries.contains_key(k)),
        "checkpoints only at applied keys"
    );
}

/// `Log::from_snapshot` without base_fences or events.
fn snap(base_frontier: Stamp, base_seq: BTreeMap<OriginId, u64>) -> Log {
    Log::from_snapshot(State::new(), base_frontier, base_seq, vec![], vec![])
        .expect("empty snapshot loads")
}

fn insert_all(log: &mut Log, events: &[Event]) -> Vec<InsertOutcome> {
    events.iter().map(|e| log.insert(e.clone())).collect()
}

#[test]
fn in_order_insert_applies() {
    let events = vec![
        connect(A, 1, 10, 1, "alice"),
        probe(X, 1, 11),
        connect(X, 2, 12, 2, "Alice"),
        probe(A, 2, 13),
    ];
    let mut log = Log::new(State::new());
    let out = insert_all(&mut log, &events);
    assert!(out.iter().all(|o| *o == InsertOutcome::Applied), "{out:?}");
    assert_eq!(log.state(), &fold_sorted(&State::new(), &events));
    assert_eq!(log.hash(), log.state().hash());
    let c = log.counters();
    assert_eq!(c.events_applied, 4);
    assert_eq!(c.rewinds, 0);
    assert_eq!(c.rewound_events, 0);
    assert_eq!(log.uncompacted_len(), 4);
    check_invariants(&log);
}

#[test]
fn late_insert_rewinds_to_checkpoint() {
    let mut log = Log::new(State::new());
    // 1,500 events at walls 10, 20, ...; checkpoint after the 1,024th (wall 10,240).
    for seq in 1..=1500 {
        assert_eq!(log.insert(probe(A, seq, seq * 10)), InsertOutcome::Applied);
    }
    assert_eq!(
        log.checkpoints.keys().copied().collect::<Vec<_>>(),
        vec![key(A, 10_240, 0)]
    );
    // Late event between A:1100 and A:1101: restore the 1,024 checkpoint, re-apply
    // A:1025..=1100 (76), the new event (1) and A:1101..=1500 (400).
    assert_eq!(
        log.insert(probe(X, 1, 11_005)),
        InsertOutcome::Rewound { depth: 477 }
    );
    let c = log.counters();
    assert_eq!(c.rewinds, 1);
    assert_eq!(c.rewound_events, 477);
    check_invariants(&log);
}

#[test]
fn late_insert_before_first_checkpoint_restores_base() {
    let mut log = Log::new(State::new());
    for seq in 1..=1500 {
        log.insert(probe(A, seq, seq * 10));
    }
    assert_eq!(
        log.insert(probe(X, 1, 5)),
        InsertOutcome::Rewound { depth: 1501 }
    );
    // Positions shifted by one: the checkpoint is now after A:1023.
    assert_eq!(
        log.checkpoints.keys().copied().collect::<Vec<_>>(),
        vec![key(A, 10_230, 0)]
    );
    check_invariants(&log);
}

#[test]
fn checkpoint_boundary_at_1024_and_1025() {
    let mut log = Log::new(State::new());
    for seq in 1..=1023 {
        log.insert(probe(A, seq, seq * 10));
    }
    assert!(log.checkpoints.is_empty());
    log.insert(probe(A, 1024, 10_240));
    assert_eq!(log.checkpoints.len(), 1);
    assert!(log.checkpoints.contains_key(&key(A, 10_240, 0)));
    log.insert(probe(A, 1025, 10_250));
    assert_eq!(log.checkpoints.len(), 1, "no checkpoint at 1,025");
    // A late insert right after the checkpoint re-applies only itself and A:1025.
    assert_eq!(
        log.insert(probe(X, 1, 10_245)),
        InsertOutcome::Rewound { depth: 2 }
    );
    // A late insert right before the checkpoint key must not restore it.
    assert_eq!(
        log.insert(probe(X, 2, 10_239)),
        InsertOutcome::Rewound { depth: 1027 }
    );
    check_invariants(&log);
    for seq in 1026..=2045 {
        log.insert(probe(A, seq, seq * 10));
    }
    assert_eq!(log.checkpoints.len(), 1);
    log.insert(probe(A, 2046, 20_460));
    assert_eq!(
        log.checkpoints.len(),
        2,
        "second checkpoint after 2,048 entries"
    );
    check_invariants(&log);
}

#[test]
fn rewind_depth_counters_accumulate() {
    let mut log = Log::new(State::new());
    for seq in 1..=10 {
        log.insert(probe(A, seq, seq * 10));
    }
    // No checkpoint yet: every rewind restores the base and re-applies everything.
    assert_eq!(
        log.insert(probe(X, 1, 95)),
        InsertOutcome::Rewound { depth: 11 }
    );
    assert_eq!(
        log.insert(probe(X, 2, 96)),
        InsertOutcome::Rewound { depth: 12 }
    );
    assert_eq!(
        log.insert(probe(C, 1, 1)),
        InsertOutcome::Rewound { depth: 13 }
    );
    assert_eq!(log.insert(probe(C, 2, 200)), InsertOutcome::Applied);
    let c = log.counters();
    assert_eq!(c.rewinds, 3);
    assert_eq!(c.rewound_events, 36);
    assert_eq!(c.events_applied, 10 + 36 + 1);
    check_invariants(&log);
}

#[test]
fn rewind_across_activate_rules_replays() {
    let first = connect(A, 1, 10, 1, "bob");
    let second = connect(X, 1, 30, 2, "Bob");
    let mut log = Log::new(State::new());
    log.insert(first.clone());
    log.insert(second.clone());
    // The same user name with no IP in the same second: a nick collision kills both (`m_nick.c` 446-497).
    assert!(log.state().users.is_empty());
    let act = activate(C, 1, 20, 2);
    assert_eq!(log.insert(act.clone()), InsertOutcome::Rewound { depth: 3 });
    assert_eq!(log.state().rules_version, 2);
    assert_eq!(
        log.state(),
        &fold_sorted(&State::new(), &[first, second, act])
    );
    check_invariants(&log);
}

#[test]
fn duplicate_is_noop() {
    let mut log = Log::new(State::new());
    let e = connect(A, 1, 10, 1, "alice");
    assert_eq!(log.insert(e.clone()), InsertOutcome::Applied);
    let before = log.clone();
    let mut changed = e.clone();
    changed.payload = Payload::Probe { value: 9 };
    assert_eq!(log.insert(e), InsertOutcome::Duplicate);
    assert_eq!(
        log.insert(changed),
        InsertOutcome::Duplicate,
        "identity is (origin, seq)"
    );
    assert_eq!(log.counters().duplicates_dropped, 2);
    let mut after = log.clone();
    after.counters = before.counters;
    assert_eq!(after, before);
}

#[test]
fn duplicate_of_unplaced_base_and_archive_is_noop() {
    let mut base_seq = BTreeMap::new();
    base_seq.insert(A, 5);
    let mut log = snap(st(A, 50), base_seq);
    assert_eq!(log.insert(probe(A, 3, 30)), InsertOutcome::Duplicate);
    assert!(log.contains(A, 5));
    assert!(!log.contains(A, 6));
    assert_eq!(log.get(A, 5), None, "base-only events are not servable");
    assert_eq!(
        log.insert(exclude(A, 6, 60, X, 0, 1, 1)),
        InsertOutcome::Applied
    );
    assert_eq!(log.insert(probe(X, 1, 70)), InsertOutcome::Unplaced);
    assert_eq!(log.insert(probe(X, 1, 70)), InsertOutcome::Duplicate);
    assert_eq!(log.compact(st(A, 65), true), 1);
    assert_eq!(log.archive_len(), 1);
    assert_eq!(
        log.insert(exclude(A, 6, 60, X, 0, 1, 1)),
        InsertOutcome::Duplicate
    );
    assert_eq!(log.counters().duplicates_dropped, 3);
    check_invariants(&log);
}

#[test]
fn insert_below_base_reports_below_base() {
    let mut log = snap(st(D, 100), BTreeMap::new());
    let before = log.clone();
    assert_eq!(log.insert(probe(X, 1, 100)), InsertOutcome::BelowBase);
    assert_eq!(log.insert(probe(X, 2, 50)), InsertOutcome::BelowBase);
    assert!(!log.contains(X, 1));
    assert_eq!(log.counters().below_base, 2);
    assert_eq!(log.state(), before.state());
    assert_eq!(log.uncompacted_len(), 0);
    assert_eq!(log.insert(probe(X, 3, 101)), InsertOutcome::Applied);
}

#[test]
fn compaction_keeps_state_and_drops_events() {
    let events: Vec<Event> = (1..=10)
        .map(|s| connect(A, s, s * 10, s as u128, &format!("n{}", s % 3)))
        .collect();
    let mut log = Log::new(State::new());
    insert_all(&mut log, &events);
    let state = log.state().clone();
    assert_eq!(log.compact(st(A, 55), false), 5);
    assert_eq!(log.state(), &state);
    assert_eq!(log.base_state(), &fold_sorted(&State::new(), &events[..5]));
    assert_eq!(log.base_frontier(), st(A, 55));
    assert_eq!(log.base_seq().get(&A), Some(&5));
    assert_eq!(log.uncompacted_len(), 5);
    assert_eq!(log.archive_len(), 0);
    assert_eq!(log.get(A, 3), None);
    assert!(log.contains(A, 3));
    assert_eq!(log.pruned().get(&A), Some(&5));
    assert_eq!(log.held_seq_vector().get(&A), Some(&10));
    assert_eq!(log.counters().compactions, 1);
    assert_eq!(log.events_after(Stamp::ZERO).len(), 5);
    check_invariants(&log);
    // No-op at or below the base frontier.
    assert_eq!(log.compact(st(A, 55), false), 0);
    assert_eq!(log.compact(st(A, 40), false), 0);
    assert_eq!(log.counters().compactions, 1);
    // A late insert above the base rewinds over the remaining entries from the base.
    assert_eq!(
        log.insert(probe(X, 1, 56)),
        InsertOutcome::Rewound { depth: 6 }
    );
    check_invariants(&log);
    assert_eq!(log.compact(st(A, 1000), false), 6);
    assert_eq!(log.state(), log.base_state());
    assert!(log.checkpoints.is_empty());
    assert_eq!(log.uncompacted_len(), 0);
    check_invariants(&log);
}

#[test]
fn compaction_drops_checkpoints_at_or_below_the_fold() {
    let mut log = Log::new(State::new());
    for seq in 1..=2100 {
        log.insert(probe(A, seq, seq * 10));
    }
    assert_eq!(log.checkpoints.len(), 2);
    let state = log.state().clone();
    assert_eq!(log.compact(st(A, 15_000), false), 1500);
    assert_eq!(log.state(), &state);
    assert_eq!(
        log.checkpoints.keys().copied().collect::<Vec<_>>(),
        vec![key(A, 20_480, 0)]
    );
    check_invariants(&log);
    assert_eq!(
        log.insert(probe(X, 1, 15_001)),
        InsertOutcome::Rewound { depth: 601 }
    );
    check_invariants(&log);
}

#[test]
fn compaction_then_late_insert_is_below_base() {
    let mut log = Log::new(State::new());
    for seq in 1..=4 {
        log.insert(probe(A, seq, seq * 10));
    }
    assert_eq!(log.compact(st(D, 30), false), 3);
    assert_eq!(log.insert(probe(X, 1, 25)), InsertOutcome::BelowBase);
    assert_eq!(log.insert(probe(X, 1, 30)), InsertOutcome::BelowBase);
    assert_eq!(
        log.insert(probe(X, 1, 31)),
        InsertOutcome::Rewound { depth: 2 }
    );
    assert_eq!(log.counters().below_base, 2);
    check_invariants(&log);
}

#[test]
fn compaction_with_archive_keeps_events_servable() {
    let mut log = Log::new(State::new());
    for seq in 1..=6 {
        log.insert(probe(A, seq, seq * 10));
    }
    assert_eq!(log.compact(st(A, 40), true), 4);
    assert_eq!(log.archive_len(), 4);
    assert_eq!(log.uncompacted_len(), 2);
    assert_eq!(log.get(A, 2), Some(&probe(A, 2, 20)));
    assert!(log.pruned().is_empty(), "archive keeps everything servable");
    assert_eq!(log.all_events().len(), 6);
    assert_eq!(log.snapshot_events().len(), 2);
    assert_eq!(log.max_stamp(), st(A, 60));
    assert_eq!(log.held_seq_vector().get(&A), Some(&6));
    log.prune_archive();
    assert_eq!(log.archive_len(), 0);
    assert_eq!(log.pruned().get(&A), Some(&4));
    assert_eq!(log.get(A, 2), None);
    assert!(log.contains(A, 2));
}

#[test]
fn readmit_orders_events_after_readmit() {
    // X:3 claims "alice" at wall 30, but X is excluded at cutoff 2; A:2 claims "Alice" at
    // wall 50; the Readmit at wall 60 places X:3 at (60, 3), after A:2.
    let x1 = connect(X, 1, 10, 1, "x");
    let x2 = probe(X, 2, 20);
    let x3 = connect(X, 3, 30, 3, "alice");
    let e = exclude(A, 1, 40, X, 2, 1, 1);
    let a2 = connect(A, 2, 50, 4, "Alice");
    let r = readmit(A, 3, 60, X, 3, 3);
    let expected = fold_in_order(&State::new(), &[&x1, &x2, &e, &a2, &r, &x3]);
    let all = [x1, x2, x3, e, a2, r];
    // Every arrival order yields the same state.
    for perm in permutations(all.len()) {
        let mut log = Log::new(State::new());
        for i in perm {
            log.insert(all[i].clone());
            check_invariants(&log);
        }
        assert_eq!(log.state(), &expected);
        assert_eq!(log.index[&(X, 3)], Some(key(A, 60, 3)));
    }
    // "alice" and "Alice" collide in the same second: both are killed, in every order.
    assert!(expected.users.contains_key(&sid(1)));
    assert!(!expected.users.contains_key(&sid(3)));
    assert!(!expected.users.contains_key(&sid(4)));
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for p in permutations(n - 1) {
        for i in 0..=p.len() {
            let mut q = p.clone();
            q.insert(i, n - 1);
            out.push(q);
        }
    }
    out
}

#[test]
fn excluded_origin_events_are_unplaced_until_readmit() {
    let mut log = Log::new(State::new());
    assert_eq!(log.insert(probe(X, 1, 10)), InsertOutcome::Applied);
    assert_eq!(
        log.insert(exclude(A, 1, 20, X, 1, 1, 1)),
        InsertOutcome::Applied
    );
    assert_eq!(log.effective_cutoff(X), Some(1));
    assert_eq!(log.readmit_horizon(X), 1);
    assert_eq!(log.readmit_horizon(A), 0);
    assert_eq!(log.effective_cutoff(A), None);
    assert_eq!(log.insert(probe(X, 2, 15)), InsertOutcome::Unplaced);
    assert_eq!(log.insert(probe(X, 3, 30)), InsertOutcome::Unplaced);
    assert_eq!(log.unplaced_counts().get(&X), Some(&2));
    assert!(!log.state().probes.contains(&(X, 2)));
    assert_eq!(log.held_seq_vector().get(&X), Some(&3));
    assert_eq!(log.snapshot_events().len(), 4);
    assert_eq!(log.insert(probe(A, 2, 40)), InsertOutcome::Applied);
    assert_eq!(
        log.insert(readmit(A, 3, 50, X, 2, 3)),
        InsertOutcome::Applied
    );
    assert!(log.unplaced.is_empty());
    assert_eq!(log.index[&(X, 2)], Some(key(A, 50, 2)));
    assert_eq!(log.index[&(X, 3)], Some(key(A, 50, 3)));
    assert!(log.state().probes.contains(&(X, 2)));
    assert_eq!(log.state().excluded[&X].readmitted_to, 3);
    assert_eq!(log.readmit_horizon(X), 3);
    // A later X event is unplaced again until the next Readmit.
    assert_eq!(log.insert(probe(X, 4, 60)), InsertOutcome::Unplaced);
    assert_eq!(
        log.insert(readmit(A, 4, 70, X, 4, 4)),
        InsertOutcome::Applied
    );
    assert_eq!(log.index[&(X, 4)], Some(key(A, 70, 4)));
    let c = log.counters();
    assert_eq!(c.excludes_applied, 1);
    assert_eq!(c.readmits_applied, 2);
    check_invariants(&log);
}

#[test]
fn late_exclude_rewinds_and_unplaces_placed_events() {
    let mut log = Log::new(State::new());
    log.insert(probe(X, 1, 10));
    log.insert(probe(X, 2, 30));
    log.insert(probe(A, 1, 40));
    assert!(log.state().probes.contains(&(X, 2)));
    assert_eq!(
        log.insert(exclude(C, 1, 20, X, 1, 1, 1)),
        InsertOutcome::Rewound { depth: 3 }
    );
    assert_eq!(log.index[&(X, 2)], None);
    assert!(!log.state().probes.contains(&(X, 2)));
    check_invariants(&log);
}

#[test]
fn readmit_with_missing_events_waits() {
    let mut log = Log::new(State::new());
    log.insert(probe(X, 1, 10));
    log.insert(exclude(A, 1, 20, X, 1, 1, 1));
    log.insert(probe(X, 2, 25));
    log.insert(probe(X, 4, 26));
    log.insert(probe(C, 1, 30));
    assert_eq!(log.stall(), None);
    assert_eq!(log.insert(readmit(A, 2, 40, X, 2, 4)), InsertOutcome::Held);
    assert_eq!(
        log.stall(),
        Some(Stall {
            readmit: key(A, 40, 0),
            origin: X,
            need_to: 4,
            cap: st(C, 30),
        })
    );
    assert!(!log.state().probes.contains(&(X, 2)));
    assert_eq!(log.insert(probe(C, 2, 50)), InsertOutcome::Held);
    assert!(!log.state().probes.contains(&(C, 2)));
    // A placed entry before the Readmit raises the cap.
    assert_eq!(log.insert(probe(C, 3, 35)), InsertOutcome::Applied);
    assert_eq!(log.stall().map(|s| s.cap), Some(st(C, 35)));
    check_invariants(&log);
    // Compaction never folds past the stall; the base frontier is clamped to the cap.
    assert_eq!(log.compact(st(C, 45), false), 4);
    assert_eq!(log.base_frontier(), st(C, 35));
    check_invariants(&log);
    // The missing event fills the range: everything up to the end is applied.
    assert_eq!(log.insert(probe(X, 3, 27)), InsertOutcome::Applied);
    assert_eq!(log.stall(), None);
    for p in [(X, 2), (X, 3), (X, 4), (C, 2)] {
        assert!(log.state().probes.contains(&p), "{p:?}");
    }
    check_invariants(&log);
}

#[test]
fn duplicate_readmit_is_noop() {
    let events: Vec<Event> = vec![
        probe(X, 1, 10),
        exclude(A, 1, 20, X, 1, 1, 1),
        probe(X, 2, 25),
        readmit(A, 2, 40, X, 2, 2),
    ];
    let mut log = Log::new(State::new());
    insert_all(&mut log, &events);
    let state = log.state().clone();
    assert_eq!(log.insert(events[3].clone()), InsertOutcome::Duplicate);
    // A second Readmit (another emitter) for the same range covers nothing new.
    assert_eq!(
        log.insert(readmit(C, 1, 45, X, 2, 2)),
        InsertOutcome::Applied
    );
    assert_eq!(log.state(), &state);
    assert_eq!(log.index[&(X, 2)], Some(key(A, 40, 2)));
    assert_eq!(log.stall(), None);
    // An overlapping Readmit with an earlier stamp takes over placement (minimum stamp).
    assert_eq!(
        log.insert(readmit(D, 1, 30, X, 2, 2)),
        InsertOutcome::Rewound { depth: 6 }
    );
    assert_eq!(log.index[&(X, 2)], Some(key(D, 30, 2)));
    check_invariants(&log);
}

#[test]
fn readmit_before_exclude_becomes_effective_when_exclude_arrives() {
    let mut log = Log::new(State::new());
    assert_eq!(
        log.insert(readmit(A, 2, 40, X, 2, 2)),
        InsertOutcome::Applied
    );
    assert!(log.inert.contains(&(A, 2)));
    assert_eq!(
        log.insert(probe(X, 2, 25)),
        InsertOutcome::Rewound { depth: 2 }
    );
    assert_eq!(
        log.insert(exclude(A, 1, 20, X, 1, 1, 1)),
        InsertOutcome::Rewound { depth: 3 }
    );
    assert!(log.inert.is_empty());
    assert_eq!(log.index[&(X, 2)], Some(key(A, 40, 2)));
    check_invariants(&log);
}

#[test]
fn fence_from_excluded_origin_is_inert() {
    let mut log = Log::new(State::new());
    log.insert(exclude(A, 1, 10, X, 0, 1, 1));
    // X:1 (weaker) excludes A, but X is closed at 0: unplaced and inert.
    assert_eq!(
        log.insert(exclude(X, 1, 20, A, 0, 0, 1)),
        InsertOutcome::Unplaced
    );
    assert!(log.inert.contains(&(X, 1)));
    assert_eq!(log.effective_cutoff(A), None);
    // Readmitting X places the Exclude, but it stays inert.
    assert_eq!(
        log.insert(readmit(C, 1, 30, X, 1, 1)),
        InsertOutcome::Applied
    );
    assert_eq!(log.index[&(X, 1)], Some(key(C, 30, 1)));
    assert!(log.inert.contains(&(X, 1)));
    assert!(!log.state().excluded.contains_key(&A));
    assert!(log.counters().inert_fences >= 1);
    check_invariants(&log);
}

#[test]
fn stronger_exclude_takes_precedence() {
    let mut log = Log::new(State::new());
    // C excludes X at 5 (1 vote); X excludes C at 3 with 2 votes: X's Exclude is stronger,
    // so C is closed at 3 and C's Exclude (C:4 > 3) is inert.
    log.insert(exclude(C, 4, 10, X, 5, 1, 1));
    assert_eq!(log.effective_cutoff(X), Some(5));
    log.insert(exclude(X, 1, 11, C, 3, 2, 1));
    assert_eq!(log.effective_cutoff(C), Some(3));
    assert_eq!(log.effective_cutoff(X), None);
    assert!(log.inert.contains(&(C, 4)));
    assert_eq!(log.index[&(C, 4)], None, "C:4 is above C's cutoff");
    assert!(!log.state().excluded.contains_key(&X));
    // Two effective Excludes of the same origin: the minimum cutoff wins.
    log.insert(exclude(A, 1, 12, C, 2, 0, 1));
    assert_eq!(log.effective_cutoff(C), Some(2));
    assert_eq!(log.state().excluded[&C].cutoff_seq, 2);
    check_invariants(&log);
}

#[test]
fn base_conflict_when_base_exclusion_becomes_inert() {
    // Worked example §9 at hub3: base excludes h1 by Y1 = h3:241 (1 vote, lowest hub 3), which
    // is kept in base_fences. X1 closes h3 at 10, so Y1 flips to inert.
    let (h1, h3) = (A, C);
    let y1 = exclude(h3, 241, 3005, h1, 10, 1, 3);
    let mut base = State::new();
    apply(&mut base, &y1);
    let base_seq = BTreeMap::from([(h1, 10), (h3, 245)]);
    let mut log = Log::from_snapshot(base, st(h3, 3400), base_seq, vec![y1], vec![])
        .expect("hub3's own snapshot loads");
    assert_eq!(log.effective_cutoff(h1), Some(10));
    assert_eq!(log.base_fences_len(), 1);
    assert_eq!(log.insert(probe(h1, 11, 3500)), InsertOutcome::Unplaced);
    check_invariants(&log);
    let before = log.clone();
    // X1 = Exclude(h3, 10, votes 2, lowest hub 1) by h1.
    let x1 = exclude(h1, 261, 3000, h3, 10, 2, 1);
    assert_eq!(log.insert(x1), InsertOutcome::BaseConflict { origin: h1 });
    assert!(!log.contains(h1, 261), "rejected without inserting");
    assert_eq!(log.counters().base_conflicts, 1);
    let mut after = log.clone();
    after.counters = before.counters;
    assert_eq!(after, before);
}

#[test]
fn from_snapshot_rejects_bad_snapshots() {
    let probe_ex = probe(A, 1, 10);
    assert_eq!(
        Log::from_snapshot(
            State::new(),
            st(A, 100),
            BTreeMap::from([(A, 1)]),
            vec![probe_ex],
            vec![]
        ),
        Err(LoadError::NotFence((A, 1)))
    );
    // A base exclusion without its Exclude event contradicts the (empty) resolution.
    let e = exclude(A, 1, 10, X, 3, 1, 1);
    let mut base = State::new();
    apply(&mut base, &e);
    assert_eq!(
        Log::from_snapshot(base, st(A, 100), BTreeMap::from([(A, 1)]), vec![], vec![]),
        Err(LoadError::BaseConflict { origin: X })
    );
    // A held Exclude closing an origin below its folded range.
    assert_eq!(
        Log::from_snapshot(
            State::new(),
            st(A, 100),
            BTreeMap::from([(X, 5)]),
            vec![],
            vec![exclude(A, 1, 200, X, 3, 1, 1)]
        ),
        Err(LoadError::BaseConflict { origin: X })
    );
    // An event at or below the base frontier.
    assert_eq!(
        Log::from_snapshot(
            State::new(),
            st(A, 100),
            BTreeMap::new(),
            vec![],
            vec![probe(X, 1, 50)]
        ),
        Err(LoadError::BelowBase((X, 1)))
    );
}

/// A snapshot base that `apply` could not have produced is refused before anything is placed:
/// here an unsigned network config at a huge version that carries the real admin key.
#[test]
fn from_snapshot_refuses_an_invalid_base() {
    let mut forged = crate::netconfig::test_config(u64::MAX - 1);
    forged.members[0].cert_sha256 = vec!["cd".repeat(32)];
    let mut base = State::new();
    base.network = Some(forged.clone());
    base.network_chain = crate::netconfig::linear_chain(vec![crate::netconfig::SignedNetConfig {
        config: forged,
        signature: Vec::new(),
        votes: 0,
    }]);
    assert_eq!(
        Log::from_snapshot(base, st(A, 100), BTreeMap::new(), vec![], vec![]),
        Err(LoadError::InvalidBase(InvalidState::NetworkChain))
    );
    let mut base = State::new();
    base.nicks.insert("ghost".into(), SessionId(1));
    assert_eq!(
        Log::from_snapshot(base, st(A, 100), BTreeMap::new(), vec![], vec![]),
        Err(LoadError::InvalidBase(InvalidState::NickIndex))
    );
}

#[test]
fn base_conflict_when_newly_closed_origin_is_already_folded() {
    let base_seq = BTreeMap::from([(X, 5)]);
    let mut log = snap(st(A, 100), base_seq);
    assert_eq!(
        log.insert(exclude(A, 1, 200, X, 3, 1, 1)),
        InsertOutcome::BaseConflict { origin: X }
    );
    // A cutoff at or above the folded range is fine.
    assert_eq!(
        log.insert(exclude(A, 1, 200, X, 5, 1, 1)),
        InsertOutcome::Applied
    );
    // A further Exclude with a lower cutoff contradicts the base.
    assert_eq!(
        log.insert(exclude(C, 1, 210, X, 4, 3, 1)),
        InsertOutcome::BaseConflict { origin: X }
    );
    assert_eq!(log.counters().base_conflicts, 2);
    check_invariants(&log);
}

#[test]
fn base_conflict_when_unplaced_event_would_land_below_base() {
    let mut log = snap(st(A, 100), BTreeMap::new());
    log.insert(exclude(X, 1, 150, C, 0, 1, 5));
    assert_eq!(log.insert(probe(C, 1, 50)), InsertOutcome::Unplaced);
    // A stronger Exclude of X makes X:1 inert, re-opening C: C:1 would land below the base.
    assert_eq!(
        log.insert(exclude(A, 1, 200, X, 0, 9, 1)),
        InsertOutcome::BaseConflict { origin: C }
    );
    check_invariants(&log);
}

#[test]
fn fence_below_base_is_rejected() {
    let mut log = snap(st(A, 100), BTreeMap::new());
    assert_eq!(
        log.insert(exclude(A, 1, 90, X, 0, 1, 1)),
        InsertOutcome::BelowBase
    );
    assert_eq!(log.effective_cutoff(X), None);
    check_invariants(&log);
}

#[test]
fn from_snapshot_resolves_base_exclusions() {
    let e = exclude(A, 1, 10, X, 3, 1, 1);
    let r = readmit(A, 2, 20, X, 4, 5);
    let mut base = State::new();
    apply(&mut base, &e);
    apply(&mut base, &r);
    let base_seq = BTreeMap::from([(X, 5), (A, 2)]);
    let mut log =
        Log::from_snapshot(base.clone(), st(A, 100), base_seq, vec![e, r], vec![]).expect("loads");
    assert_eq!(log.state(), &base);
    assert_eq!(log.effective_cutoff(X), Some(3));
    assert_eq!(log.readmit_horizon(X), 5);
    assert_eq!(log.insert(probe(X, 5, 50)), InsertOutcome::Duplicate);
    assert_eq!(log.insert(probe(X, 6, 150)), InsertOutcome::Unplaced);
    assert_eq!(
        log.insert(readmit(A, 3, 160, X, 6, 6)),
        InsertOutcome::Applied
    );
    assert_eq!(log.index[&(X, 6)], Some(key(A, 160, 6)));
    assert_eq!(log.held_seq_vector().get(&X), Some(&6));
    check_invariants(&log);
}

#[test]
fn accessors_report_held_events() {
    let mut log = Log::new(State::new());
    log.insert(probe(A, 1, 10));
    log.insert(probe(A, 3, 30));
    log.insert(probe(X, 1, 20));
    log.insert(exclude(A, 2, 25, C, 0, 1, 1));
    log.insert(probe(C, 1, 5));
    assert_eq!(log.held_seq_vector().get(&A), Some(&3));
    let after: Vec<EventId> = log.events_after(st(A, 10)).iter().map(|e| e.id()).collect();
    assert_eq!(after, vec![(X, 1), (A, 2), (A, 3)]);
    let all: Vec<EventId> = log.all_events().iter().map(|e| e.id()).collect();
    assert_eq!(all, vec![(A, 1), (A, 2), (A, 3), (X, 1), (C, 1)]);
    let snap: Vec<EventId> = log.snapshot_events().iter().map(|e| e.id()).collect();
    assert_eq!(snap, vec![(A, 1), (X, 1), (A, 2), (A, 3), (C, 1)]);
    assert_eq!(log.max_stamp(), st(A, 30));
    assert_eq!(log.uncompacted_len(), 5);
    assert_eq!(log.unplaced_counts(), BTreeMap::from([(C, 1)]));
    assert_eq!(log.get(C, 1), Some(&probe(C, 1, 5)));
    assert!(log.contains(C, 1));
    check_invariants(&log);
}

#[test]
fn is_applied_covers_base_applied_unplaced_and_held() {
    let mut log = Log::new(State::new());
    // Unknown events are not applied.
    assert!(!log.is_applied(A, 1));
    for s in 1..=4 {
        log.insert(probe(A, s, s * 10));
    }
    assert!(log.is_applied(A, 1) && log.is_applied(A, 4));
    assert!(!log.is_applied(A, 5));
    // Base-covered: folded events (dropped from the index, not archived) count as applied.
    assert_eq!(log.compact(st(A, 25), false), 2);
    assert_eq!(log.get(A, 1), None);
    assert!(log.is_applied(A, 1) && log.is_applied(A, 2));
    assert!(log.is_applied(A, 3));
    // Archived folded events too.
    let mut archived = Log::new(State::new());
    archived.insert(probe(A, 1, 10));
    archived.compact(st(A, 10), true);
    assert!(archived.is_applied(A, 1));

    // Unplaced: an excluded origin's events beyond the cutoff.
    let mut log = Log::new(State::new());
    log.insert(probe(X, 1, 10));
    log.insert(exclude(A, 1, 20, X, 1, 1, 1));
    assert_eq!(log.insert(probe(X, 2, 25)), InsertOutcome::Unplaced);
    assert!(log.is_applied(X, 1));
    assert!(!log.is_applied(X, 2));
    // Held: placed behind a stalled Readmit (X 3 missing), so not applied yet.
    log.insert(probe(X, 4, 26));
    assert_eq!(log.insert(readmit(A, 2, 40, X, 2, 4)), InsertOutcome::Held);
    assert_eq!(log.insert(probe(C, 1, 50)), InsertOutcome::Held);
    assert!(log.index[&(X, 2)].is_some(), "placed after the Readmit");
    for (o, s) in [(X, 2), (X, 4), (C, 1), (A, 2)] {
        assert!(!log.is_applied(o, s), "{o:?} {s} is held");
    }
    // The missing event arrives: everything up to the end is applied.
    assert_eq!(log.insert(probe(X, 3, 27)), InsertOutcome::Applied);
    for (o, s) in [(X, 2), (X, 3), (X, 4), (C, 1), (A, 2)] {
        assert!(log.is_applied(o, s), "{o:?} {s}");
    }
}

/// The archive travels as one byte string of postcard-encoded events (the hot-reload blob), through
/// MessagePack and postcard alike; the map an older blob holds still reads.
#[test]
fn archive_serializes_as_event_bytes_and_reads_the_old_map() {
    let mut log = Log::new(State::new());
    for seq in 1..=6 {
        log.insert(probe(A, seq, seq * 10));
        log.insert(connect(
            X,
            seq,
            seq * 10 + 1,
            u128::from(seq),
            &format!("n{seq}"),
        ));
    }
    assert_eq!(log.compact(st(A, 45), true), 8);
    assert_eq!(log.archive_len(), 8);

    let named = rmp_serde::to_vec_named(&log).expect("msgpack");
    let back: Log = rmp_serde::from_slice(&named).expect("msgpack back");
    assert_eq!(back, log);
    let back: Log = crate::encoding::decode(&crate::encoding::encode(&log)).expect("postcard back");
    assert_eq!(back, log);

    #[derive(Serialize)]
    struct Old<'a> {
        archive: &'a BTreeMap<(OriginId, u64), Event>,
    }
    #[derive(Debug, PartialEq, Deserialize)]
    struct New {
        #[serde(with = "crate::event_bytes::by_id")]
        archive: BTreeMap<(OriginId, u64), Event>,
    }
    let old = rmp_serde::to_vec_named(&Old {
        archive: &log.archive,
    })
    .expect("msgpack");
    let new: New = rmp_serde::from_slice(&old).expect("the old map");
    assert_eq!(new.archive, log.archive);
    // The event bytes are smaller than the map.
    let now = rmp_serde::to_vec_named(&log).expect("msgpack").len();
    let mut as_map = log.clone();
    as_map.archive.clear();
    let without = rmp_serde::to_vec_named(&as_map).expect("msgpack").len();
    assert!(
        now - without < old.len(),
        "{} vs {}",
        now - without,
        old.len()
    );
}

/// A log decoded from a handover blob: the hash is recomputed, the user index rebuilt by `sync_derived`.
#[test]
fn a_decoded_log_rebuilds_its_derived_data() {
    let mut log = Log::new(State::new());
    log.insert(connect(A, 1, 10, 1, "alice"));
    log.insert(connect(X, 1, 20, 2, "bob"));
    let before = log.hash();
    let blob = rmp_serde::to_vec_named(&log).expect("msgpack");
    let mut back: Log = rmp_serde::from_slice(&blob).expect("decoded");
    assert_eq!(back.hash(), before);
    assert_eq!(
        back.current.user_index.users_by_owner(&back.current.users),
        None
    );
    back.sync_derived();
    let counts = back
        .current
        .user_index
        .users_by_owner(&back.current.users)
        .expect("in step");
    assert_eq!(
        counts.iter().map(|(o, n)| (*o, *n)).collect::<Vec<_>>(),
        [(A, 1), (X, 1)]
    );
    // Later changes, a rewind among them, are hashed afresh.
    back.insert(probe(A, 2, 30));
    back.insert(connect(C, 1, 5, 3, "carol"));
    assert_eq!(back.hash(), back.current.hash());
    check_invariants(&back);
}
