//! Fence resolution across compaction and snapshots.

use super::*;

/// Item 1 of §7.10.7. `forced_inert` is path dependent, so an inert candidate can decide which
/// other candidate is forced inert: A1 (self-exclusion at 0) closes A1 during the first pass,
/// which forces B's stronger Exclude of X inert; A1 itself ends inert and placed. Folding A1 keeps
/// it a candidate (in `base_fences`), so the resolution does not change.
#[test]
fn compaction_of_inert_exclude_keeps_resolution() {
    let a1 = OriginId {
        server: ServerId(1),
        incarnation: Incarnation(2),
    };
    let events = vec![
        exclude(A, 1, 4, A, 0, 0, 0),
        exclude(a1, 1, 10, a1, 0, 0, 0),
        exclude(A, 2, 13, A, 0, 0, 0),
        exclude(X, 2, 15, A, 0, 0, 0),
        exclude(a1, 2, 19, X, 2, 1, 2),
    ];
    let mut log = Log::new(State::new());
    insert_all(&mut log, &events);
    let twin = log.clone();
    check_invariants(&log);
    assert_eq!(log.effective_cutoff(A), Some(0));
    assert_eq!(log.effective_cutoff(X), None);
    assert!(log.inert.contains(&(a1, 1)) && log.inert.contains(&(a1, 2)));
    assert_eq!(log.index[&(a1, 1)], Some(key(a1, 10, 0)));
    assert!(log.compact(st(D, 11), false) >= 1);
    assert!(log.base_fences.contains_key(&(a1, 1)));
    check_invariants(&log);
    assert_eq!(log.effective_cutoff(A), Some(0));
    assert_eq!(log.effective_cutoff(X), None);
    assert!(log.inert.contains(&(a1, 1)) && log.inert.contains(&(a1, 2)));
    assert!(!log.state().excluded.contains_key(&X));
    assert_eq!(log.hash(), twin.hash());
    assert_eq!(log.stall(), twin.stall());
    assert_eq!(log.counters().resolution_drift, 0);
}

/// The S/P/Q chain of §7.10.1 plus a Readmit that places P (P's emitter p is closed by Q).
///
/// Candidate order S, P, Q. Full set: S is forced inert (s closed at 1 by P), then P (p closed
/// at 1 by Q); only Q is effective and T is open. The Readmit is stamped after Q (causal), so
/// the fold order by stamp is S, Q, then P. Before §7.10, folding the inert P dropped it, which
/// made S effective and closed T.
struct Chain {
    s: OriginId,
    p: OriginId,
    t: OriginId,
    e: OriginId,
    /// P = Exclude(s, 1) by p:2, keyed at (R.stamp, 2).
    p_ex: Event,
    /// S = Exclude(T, 0) by s:2, strongest.
    s_ex: Event,
    /// Q = Exclude(p, 1) by q:1, weakest.
    q_ex: Event,
    /// Folds p:1, s:1, T:1 and S.
    fold_s: Stamp,
    /// Folds Q.
    fold_q: Stamp,
    /// Folds R and P.
    fold_p: Stamp,
}

fn origin_n(n: u32) -> OriginId {
    OriginId {
        server: ServerId(n),
        incarnation: Incarnation(1),
    }
}

impl Chain {
    fn new() -> Chain {
        let (s, p, q, t, e) = (
            origin_n(1),
            origin_n(2),
            origin_n(3),
            origin_n(4),
            origin_n(5),
        );
        Chain {
            s,
            p,
            t,
            e,
            p_ex: exclude(p, 2, 10, s, 1, 8, 1),
            s_ex: exclude(s, 2, 20, t, 0, 9, 1),
            q_ex: exclude(q, 1, 30, p, 1, 7, 1),
            fold_s: st(s, 20),
            fold_q: st(q, 30),
            fold_p: st(e, 35),
        }
    }

    fn events(&self) -> Vec<Event> {
        vec![
            probe(self.p, 1, 1),
            probe(self.s, 1, 2),
            probe(self.t, 1, 3),
            self.p_ex.clone(),
            self.s_ex.clone(),
            self.q_ex.clone(),
            readmit(self.e, 1, 35, self.p, 2, 2),
            probe(self.t, 2, 40),
        ]
    }
}

/// Item 2 of §7.10.7: folding the chain one Exclude at a time never changes the resolution.
#[test]
fn three_way_chain_fold_is_stable() {
    let ch = Chain::new();
    let mut twin = Log::new(State::new());
    insert_all(&mut twin, &ch.events());
    check_invariants(&twin);
    assert_eq!(twin.effective_cutoff(ch.t), None, "T open");
    assert_eq!(twin.effective_cutoff(ch.p), Some(1));
    assert_eq!(twin.effective_cutoff(ch.s), None);
    assert!(twin.inert.contains(&ch.s_ex.id()) && twin.inert.contains(&ch.p_ex.id()));
    assert_eq!(twin.index[&ch.p_ex.id()], Some(key(ch.e, 35, 2)));
    assert!(twin.state().probes.contains(&(ch.t, 2)));

    let mut log = twin.clone();
    for (w, folded, id) in [
        (ch.fold_s, 4, ch.s_ex.id()),
        (ch.fold_q, 1, ch.q_ex.id()),
        (ch.fold_p, 2, ch.p_ex.id()),
    ] {
        assert_eq!(log.compact(w, false), folded);
        assert!(log.base_fences.contains_key(&id));
        check_invariants(&log);
        assert_eq!(
            log.effective_cutoff(ch.t),
            None,
            "T open after folding {id:?}"
        );
        assert_eq!(log.hash(), twin.hash());
        assert_eq!(log.fences.closed, twin.fences.closed);
        assert_eq!(log.stall(), twin.stall());
        for f in [&ch.p_ex, &ch.s_ex, &ch.q_ex] {
            assert_eq!(log.inert.contains(&f.id()), twin.inert.contains(&f.id()));
        }
        // A snapshot of every intermediate base loads to the same log.
        let loaded = Log::from_snapshot(
            log.base_state().clone(),
            log.base_frontier(),
            log.base_seq().clone(),
            log.base_fences(),
            log.snapshot_events(),
        )
        .expect("loads");
        assert_eq!(loaded.hash(), twin.hash());
        assert_eq!(loaded.inert, log.inert);
    }
    assert_eq!(log.base_fences_len(), 4, "S, Q, R and P");
    assert_eq!(log.uncompacted_len(), 1);
    assert_eq!(log.counters().resolution_drift, 0);
}

/// W (strongest) is forced inert in the first pass because H closes w; H is then forced inert
/// because K closes h. W ends inert although w is open, and only because H is held. Stamps:
/// W 10, K 20, H 30.
struct Fork {
    h: OriginId,
    tw: OriginId,
    r: OriginId,
    /// W = Exclude(tw, 0) by w:1.
    w_ex: Event,
    /// Folds W only.
    fold_w: Stamp,
}

impl Fork {
    fn new() -> Fork {
        let (w, h, tw, r) = (origin_n(1), origin_n(2), origin_n(4), origin_n(6));
        Fork {
            h,
            tw,
            r,
            w_ex: exclude(w, 1, 10, tw, 0, 9, 1),
            fold_w: st(w, 10),
        }
    }

    fn events(&self) -> Vec<Event> {
        let (w, k) = (origin_n(1), origin_n(3));
        vec![
            self.w_ex.clone(),
            // K = Exclude(h, 0) by k:1, weakest.
            exclude(k, 1, 20, self.h, 0, 7, 1),
            // H = Exclude(w, 0) by h:1.
            exclude(self.h, 1, 30, w, 0, 8, 1),
        ]
    }
}

/// Item 5 of §7.10.7: W is folded inert only because of the held H (later stamp). The bulk load
/// sees both; loading W alone and inserting K and H afterwards flips W: a false BaseConflict.
#[test]
fn bulk_load_record_inert_via_held_exclude() {
    let f = Fork::new();
    let mut log = Log::new(State::new());
    insert_all(&mut log, &f.events());
    assert!(log.inert.contains(&f.w_ex.id()));
    assert_eq!(log.effective_cutoff(f.tw), None);
    assert_eq!(log.compact(f.fold_w, false), 1);
    check_invariants(&log);
    let loaded = Log::from_snapshot(
        log.base_state().clone(),
        log.base_frontier(),
        log.base_seq().clone(),
        log.base_fences(),
        log.snapshot_events(),
    )
    .expect("bulk load");
    check_invariants(&loaded);
    assert!(loaded.inert.contains(&f.w_ex.id()));
    assert_eq!(loaded.effective_cutoff(f.tw), None);
    assert_eq!(loaded.hash(), log.hash());
    assert_eq!(loaded.inert, log.inert);
    assert_eq!(loaded.fences.closed, log.fences.closed);

    let mut incremental = Log::from_snapshot(
        log.base_state().clone(),
        log.base_frontier(),
        log.base_seq().clone(),
        log.base_fences(),
        vec![],
    )
    .expect("W alone loads: W is effective");
    assert!(!incremental.inert.contains(&f.w_ex.id()));
    let outcomes = insert_all(&mut incremental, &log.snapshot_events());
    assert!(
        outcomes.contains(&InsertOutcome::BaseConflict { origin: f.tw }),
        "{outcomes:?}"
    );
}

/// Found by `compaction_schedule_independent` (§7.10.8): a Readmit keyed before the effective
/// Exclude of its target is applied while the target is not yet in `state.excluded`, so the base
/// never records it in `readmitted_to`. Keeping the folded Readmit as a resolution input keeps
/// the readmitted event's placement, and the base check no longer mistakes the readmitted
/// folded event for one folded above the cutoff.
#[test]
fn readmit_folded_before_its_exclude_keeps_resolution() {
    let events = vec![
        probe(A, 1, 1),
        probe(A, 2, 3),
        readmit(X, 1, 2, A, 2, 3),
        exclude(X, 2, 4, A, 1, 0, 1),
        probe(A, 3, 5),
    ];
    let mut twin = Log::new(State::new());
    insert_all(&mut twin, &events);
    assert_eq!(twin.index[&(A, 2)], Some(key(X, 2, 2)));
    assert_eq!(twin.index[&(A, 3)], Some(key(X, 2, 3)));
    let mut log = twin.clone();
    // Folds A:1, the Readmit and the events it keys at (X@2, seq); the Exclude stays held.
    assert_eq!(log.compact(st(X, 2), false), 4);
    assert!(
        !log.base_state().excluded.contains_key(&A),
        "Readmit applied before Exclude"
    );
    check_invariants(&log);
    assert_eq!(log.hash(), twin.hash());
    // Inserting an unrelated fence is no BaseConflict.
    let other = exclude(C, 1, 10, D, 0, 0, 1);
    assert_eq!(log.insert(other.clone()), InsertOutcome::Applied);
    twin.insert(other);
    check_invariants(&log);
    assert_eq!(log.hash(), twin.hash());
    let loaded = Log::from_snapshot(
        log.base_state().clone(),
        log.base_frontier(),
        log.base_seq().clone(),
        log.base_fences(),
        log.snapshot_events(),
    )
    .expect("loads");
    assert_eq!(loaded.hash(), twin.hash());
}

#[test]
fn key_collision_is_rejected() {
    let mut log = Log::new(State::new());
    assert_eq!(log.insert(probe(A, 1, 10)), InsertOutcome::Applied);
    let before = log.clone();
    // Same origin, different seq, equal stamp.
    assert_eq!(log.insert(probe(A, 2, 10)), InsertOutcome::KeyCollision);
    // A fence with a colliding key is rejected too.
    assert_eq!(
        log.insert(exclude(A, 2, 10, X, 0, 1, 1)),
        InsertOutcome::KeyCollision
    );
    assert_eq!(log, before, "log unchanged");
    assert!(!log.contains(A, 2));
    check_invariants(&log);
    // The genuine A:2 still inserts.
    assert_eq!(log.insert(probe(A, 2, 11)), InsertOutcome::Applied);
    check_invariants(&log);
}

/// A fence insert that re-places an already-held event onto a key another held entry occupies
/// (equal stamps) is a collision too, decided before anything changes.
#[test]
fn key_collision_on_re_placement_is_rejected() {
    let mut log = Log::new(State::new());
    // A excludes X at cutoff 1: X:1 stays placed, the forged X:2 (same stamp) is unplaced.
    assert_eq!(
        log.insert(exclude(A, 1, 10, X, 1, 1, 1)),
        InsertOutcome::Applied
    );
    assert_eq!(log.insert(probe(X, 1, 50)), InsertOutcome::Applied);
    assert_eq!(log.insert(probe(X, 2, 50)), InsertOutcome::Unplaced);
    check_invariants(&log);
    let before = log.clone();
    // A stronger Exclude of A makes A:1 inert, so X:2 would return to its own key, held by X:1.
    assert_eq!(
        log.insert(exclude(C, 1, 60, A, 0, 9, 1)),
        InsertOutcome::KeyCollision
    );
    assert_eq!(log, before, "log unchanged");
    assert!(!log.contains(C, 1));
    check_invariants(&log);
}

#[test]
fn from_snapshot_rejects_key_collisions() {
    // Two events with equal stamps.
    assert_eq!(
        Log::from_snapshot(
            State::new(),
            Stamp::ZERO,
            BTreeMap::new(),
            vec![],
            vec![probe(X, 1, 50), probe(X, 2, 50)]
        ),
        Err(LoadError::KeyCollision((X, 2)))
    );
    // The same pair behind fences: C:1 makes A:1 inert, so X is open and both events take
    // their own (equal) key.
    assert_eq!(
        Log::from_snapshot(
            State::new(),
            Stamp::ZERO,
            BTreeMap::new(),
            vec![],
            vec![
                exclude(A, 1, 10, X, 1, 1, 1),
                exclude(C, 1, 60, A, 0, 9, 1),
                probe(X, 1, 50),
                probe(X, 2, 50),
            ]
        ),
        Err(LoadError::KeyCollision((X, 2)))
    );
}

/// Item 6 of §7.10.7: a folded inert Exclude that becomes effective is caught only by the flip
/// rule ((i′) and (ii) see nothing folded above any cutoff).
#[test]
fn flip_of_folded_exclude_is_base_conflict() {
    let f = Fork::new();
    let mut log = Log::new(State::new());
    insert_all(&mut log, &f.events());
    assert_eq!(log.compact(f.fold_w, false), 1);
    assert!(log.inert.contains(&f.w_ex.id()));
    assert_eq!(log.base_fences(), vec![f.w_ex.clone()]);
    check_invariants(&log);
    let before = log.clone();
    // K2 = Exclude(h, 0), strongest: H is skipped in the first pass, so W stays effective.
    let k2 = exclude(f.r, 1, 50, f.h, 0, 10, 1);
    assert_eq!(
        log.insert(k2.clone()),
        InsertOutcome::BaseConflict { origin: f.tw }
    );
    let mut after = log.clone();
    after.counters = before.counters;
    assert_eq!(after, before);
    // The same change in an uncompacted log is an ordinary rewind.
    let mut twin = Log::new(State::new());
    insert_all(&mut twin, &f.events());
    assert!(matches!(twin.insert(k2), InsertOutcome::Rewound { .. }));
    assert!(!twin.inert.contains(&f.w_ex.id()));
    assert_eq!(twin.effective_cutoff(f.tw), Some(0));
    check_invariants(&twin);
}
