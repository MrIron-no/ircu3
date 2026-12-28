//! Branch placement and Merge rebuild (split-semantics.md §4 "Log").
//!
//! The network is {1,2} (side A, origins `O1`, `O2`) and {3,4} (side B, `O3`, `O4`). Every origin connects one
//! user before the split; the sides then partition, live on, and a Merge by `O1` joins them. Side states (blobs)
//! are the states of side-local logs at their cuts, so the merged state is what `merge_sides` makes of them.

use std::collections::BTreeSet;

use proptest::prelude::*;

use super::*;
use crate::event::SideRef;
use crate::merge::{SideState, merge_sides};

fn origin(server: u32) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

const O1: OriginId = OriginId {
    server: ServerId(1),
    incarnation: Incarnation(1),
};
const O2: OriginId = OriginId {
    server: ServerId(2),
    incarnation: Incarnation(1),
};
const O3: OriginId = OriginId {
    server: ServerId(3),
    incarnation: Incarnation(1),
};
const O4: OriginId = OriginId {
    server: ServerId(4),
    incarnation: Incarnation(1),
};

/// Stamp of the Merge in every scenario.
const M_AT: u64 = 200;

fn servers(ids: &[u32]) -> BTreeSet<ServerId> {
    ids.iter().map(|i| ServerId(*i)).collect()
}

fn node(own: u32) -> Log {
    Log::with_checkpoint_every(State::new(), 3)
        .with_own_server(ServerId(own))
        .expect("empty log")
}

fn nick(o: OriginId, seq: u64, wall_ms: u64, session: u128, to: &str) -> Event {
    ev(
        o,
        seq,
        wall_ms,
        Payload::NickChange {
            session: sid(session),
            nick: to.into(),
        },
    )
}

fn partition(o: OriginId, seq: u64, wall_ms: u64, side: &[u32], cut: &[(OriginId, u64)]) -> Event {
    ev(
        o,
        seq,
        wall_ms,
        Payload::Partition {
            side: servers(side),
            cut: cut.iter().copied().collect(),
        },
    )
}

fn merge_event(o: OriginId, seq: u64, wall_ms: u64, sides: Vec<SideRef>) -> Event {
    ev(o, seq, wall_ms, Payload::Merge { sides })
}

/// Highest seq per origin among `events`.
fn cut_of(events: &[&Event]) -> BTreeMap<OriginId, u64> {
    let mut cut = BTreeMap::new();
    for e in events {
        let v = cut.entry(e.origin).or_insert(0);
        *v = (*v).max(e.seq);
    }
    cut
}

/// One side at its cut: the blob and its `SideRef`.
fn side_ref(own: u32, side: &[u32], events: &[&Event]) -> (SideState, SideRef) {
    let mut log = node(own);
    for e in events {
        log.insert((*e).clone());
    }
    assert_eq!(log.stop_key(), None);
    let blob = SideState {
        state: log.state().clone(),
    };
    let r = SideRef {
        side: servers(side),
        cut: cut_of(events),
        max_stamp: events.iter().map(|e| e.stamp).max().unwrap_or(Stamp::ZERO),
        hash: blob.hash(),
    };
    (blob, r)
}

/// A two-branch history and the Merge of both branches.
#[derive(Clone)]
struct Split {
    pre: Vec<Event>,
    pa: Event,
    pb: Event,
    a: Vec<Event>,
    b: Vec<Event>,
    blobs: Vec<SideState>,
    m: Event,
    /// Post-cut events (some stamped before the Merge), per-origin seq order.
    post: Vec<Event>,
}

impl Split {
    /// `a` and `b` are the side events after the Partitions (O1 seq from 4, O2 from 3; O3 from 4, O4 from 3), `post`
    /// the events after the cut (O1's after the Merge, which is O1's next seq).
    fn new(a: Vec<Event>, b: Vec<Event>, post: impl FnOnce(u64) -> Vec<Event>) -> Split {
        let pre = vec![
            connect(O1, 1, 10, 1, "u1"),
            connect(O2, 1, 11, 2, "u2"),
            connect(O3, 1, 12, 3, "u3"),
            connect(O4, 1, 13, 4, "u4"),
            probe(O1, 2, 20),
            probe(O3, 2, 21),
            probe(O2, 2, 22),
            probe(O4, 2, 23),
        ];
        let pa = partition(O1, 3, 100, &[1, 2], &[(O3, 2), (O4, 2)]);
        let pb = partition(O3, 3, 101, &[3, 4], &[(O1, 2), (O2, 2)]);
        let side_a: Vec<&Event> = pre.iter().chain([&pa]).chain(&a).collect();
        let side_b: Vec<&Event> = pre.iter().chain([&pb]).chain(&b).collect();
        let (blob_a, ref_a) = side_ref(1, &[1, 2], &side_a);
        let (blob_b, ref_b) = side_ref(3, &[3, 4], &side_b);
        let m_seq = ref_a.cut[&O1] + 1;
        let m = merge_event(O1, m_seq, M_AT, vec![ref_a, ref_b]);
        Split {
            post: post(m_seq),
            pre,
            pa,
            pb,
            a,
            b,
            blobs: vec![blob_a, blob_b],
            m,
        }
    }

    /// The table scenario: a nick race between post-cut events placed after the Merge.
    fn table() -> Split {
        Split::new(
            vec![nick(O1, 4, 110, 1, "carol"), connect(O2, 3, 115, 5, "dave")],
            vec![nick(O3, 4, 112, 3, "erin"), probe(O4, 3, 117)],
            |m_seq| {
                vec![
                    // B, before it learnt of the Merge.
                    connect(O3, 5, 190, 6, "frank"),
                    // A, after its blob was taken but before the Merge.
                    nick(O2, 4, 195, 2, "frank"),
                    nick(O4, 4, 210, 4, "carol"),
                    nick(O1, m_seq + 1, 220, 1, "gina"),
                ]
            },
        )
    }

    fn all(&self) -> Vec<Event> {
        self.pre
            .iter()
            .chain([&self.pa, &self.pb])
            .chain(&self.a)
            .chain(&self.b)
            .chain([&self.m])
            .chain(&self.post)
            .cloned()
            .collect()
    }

    /// Independent reference: `merge_sides` of the blobs, then the post-cut events by own stamp.
    fn expected(&self) -> State {
        let merged = merge_sides(&self.blobs).state;
        fold_sorted(&merged, &self.post)
    }

    fn provide(&self, log: &mut Log) {
        for b in &self.blobs {
            log.provide_blob(b.clone());
        }
    }
}

/// Branch-aware invariants (`check_invariants` plus blob bookkeeping).
fn check(log: &Log) {
    check_invariants(log);
    let referenced = log.referenced_blobs();
    assert!(
        log.blobs.keys().all(|h| referenced.contains(h)),
        "only referenced blobs"
    );
}

// ---- Foreign hold ----

#[test]
fn partition_makes_far_side_events_foreign() {
    let sp = Split::table();
    let mut n1 = node(1);
    insert_all(&mut n1, &sp.pre);
    assert_eq!(n1.insert(sp.pa.clone()), InsertOutcome::Applied);
    assert_eq!(n1.branch_side(), Some(&servers(&[1, 2])));
    // B's Partition and everything of B after the cut is foreign: held aside, not applied.
    assert_eq!(n1.insert(sp.pb.clone()), InsertOutcome::Foreign);
    for e in &sp.b {
        assert_eq!(n1.insert(e.clone()), InsertOutcome::Foreign, "{:?}", e.id());
    }
    // A's own events apply.
    for e in &sp.a {
        assert_eq!(n1.insert(e.clone()), InsertOutcome::Applied);
    }
    assert_eq!(n1.aside_len(), 3);
    assert!(n1.contains(O3, 4) && !n1.is_applied(O3, 4));
    assert_eq!(
        n1.state(),
        &fold_sorted(
            &State::new(),
            &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat()
        )
    );
    // Far users stay as soft users until a `Netsplit` (split-semantics.md, "Soft split").
    assert!(n1.state().users.contains_key(&sid(3)));
    assert!(n1.state().soft_split.contains_key(&ServerId(3)));
    assert_eq!(n1.counters().foreign, 3);
    check(&n1);
}

#[test]
fn partition_arriving_after_foreign_events_rewinds_them_out() {
    let sp = Split::table();
    let mut n2 = node(2);
    insert_all(&mut n2, &sp.pre);
    // B's events arrive first: no Partition yet, so they are on this branch.
    for e in &sp.b {
        assert!(matches!(
            n2.insert(e.clone()),
            InsertOutcome::Applied | InsertOutcome::Rewound { .. }
        ));
    }
    assert!(n2.is_applied(O3, 4));
    assert!(matches!(
        n2.insert(sp.pa.clone()),
        InsertOutcome::Rewound { .. }
    ));
    assert!(!n2.is_applied(O3, 4) && n2.contains(O3, 4));
    assert_eq!(n2.aside_len(), 2);
    assert_eq!(
        n2.state(),
        &fold_sorted(
            &State::new(),
            &[&sp.pre[..], std::slice::from_ref(&sp.pa)].concat()
        )
    );
    check(&n2);
}

#[test]
fn partition_needs_the_own_server_in_its_side() {
    let sp = Split::table();
    // Node 3 holds A's Partition (asymmetric delivery): it is not its branch, so it is inert.
    let mut n3 = node(3);
    insert_all(&mut n3, &sp.pre);
    n3.insert(sp.pa.clone());
    assert_eq!(n3.branch_side(), None);
    assert!(n3.branch.inert.contains(&sp.pa.id()));
    assert!(n3.state().users.contains_key(&sid(3)) && n3.state().users.contains_key(&sid(1)));
    // Without an own server no Partition is effective.
    let mut anon = Log::new(State::new());
    insert_all(&mut anon, &sp.pre);
    anon.insert(sp.pa.clone());
    assert_eq!(anon.branch_side(), None);
    check(&n3);
    check(&anon);
}

#[test]
fn foreign_hold_is_bounded_and_keeps_the_highest_stamps() {
    let pa = partition(O1, 1, 100, &[1, 2], &[]);
    let far: Vec<Event> = (1..=100).map(|s| probe(O3, s, 1000 + s)).collect();
    let mut forward = node(1);
    forward.set_aside_cap(8);
    forward.insert(pa.clone());
    let out = insert_all(&mut forward, &far);
    assert!(out.iter().all(|o| *o == InsertOutcome::Foreign));
    assert_eq!(forward.aside_len(), 8);
    assert_eq!(forward.counters().foreign_dropped, 92);
    let kept: Vec<u64> = forward.aside.keys().map(|(_, s)| *s).collect();
    assert_eq!(kept, (93..=100).collect::<Vec<_>>());
    assert!(!forward.contains(O3, 92) && forward.contains(O3, 93));
    // Arrival order does not matter: the held set is the cap's worth of highest stamps.
    let mut backward = node(1);
    backward.set_aside_cap(8);
    let mut rev = far.clone();
    rev.reverse();
    insert_all(&mut backward, &rev);
    backward.insert(pa);
    assert_eq!(backward.aside, forward.aside);
    check(&forward);
    check(&backward);
}

// ---- Merge placement ----

#[test]
fn merge_places_post_cut_events_after_itself() {
    let sp = Split::table();
    let mut n1 = node(1);
    insert_all(
        &mut n1,
        &[
            &sp.pre[..],
            &[sp.pa.clone(), sp.pb.clone()],
            &sp.a[..],
            &sp.b[..],
        ]
        .concat(),
    );
    // O2's post-cut event before the Merge is still on the branch at its own stamp.
    assert_eq!(n1.insert(sp.post[1].clone()), InsertOutcome::Applied);
    assert_eq!(n1.index[&sp.post[1].id()], Some(key(O2, 195, 0)));
    assert!(matches!(n1.insert(sp.m.clone()), InsertOutcome::Held));
    sp.provide(&mut n1);
    let m_key = sp.m.order_key();
    // Moved right after M, ordered by own stamp.
    assert_eq!(
        n1.index[&sp.post[1].id()],
        Some(OrderKey::after_merge(m_key.stamp, st(O2, 195)))
    );
    // B's events up to the cut are subsumed: held aside until M is final, never applied.
    assert_eq!(n1.index.get(&(O3, 4)), Some(&None));
    assert!(n1.contains(O3, 4) && !n1.is_applied(O3, 4));
    assert_eq!(n1.aside_len(), 3);
    assert_eq!(n1.insert(sp.b[1].clone()), InsertOutcome::Duplicate);
    // B's post-cut event stamped before M goes after M; later ones keep their own stamps.
    assert!(matches!(
        n1.insert(sp.post[0].clone()),
        InsertOutcome::Rewound { .. }
    ));
    assert_eq!(
        n1.index[&sp.post[0].id()],
        Some(OrderKey::after_merge(m_key.stamp, st(O3, 190)))
    );
    insert_all(&mut n1, &sp.post[2..]);
    assert_eq!(n1.index[&sp.post[2].id()], Some(key(O4, 210, 0)));
    assert_eq!(n1.state(), &sp.expected());
    // frank (190) took the nick in the same second as O2's change to it (195): the nick collision killed both.
    assert!(!n1.state().users.contains_key(&sid(2)));
    assert!(!n1.state().users.contains_key(&sid(6)));
    assert_eq!(n1.counters().merges_applied, 1);
    check(&n1);
}

#[test]
fn merge_keeps_per_origin_fifo() {
    let sp = Split::new(vec![], vec![], |_| {
        vec![
            probe(O3, 4, 150),
            probe(O3, 5, 160),
            probe(O3, 6, 170),
            probe(O3, 7, 230),
        ]
    });
    let mut n1 = node(1);
    let mut all = sp.all();
    all.reverse();
    insert_all(&mut n1, &all);
    sp.provide(&mut n1);
    let keys: Vec<OrderKey> = (4..=7)
        .map(|s| n1.index[&(O3, s)].expect("placed"))
        .collect();
    assert!(keys.windows(2).all(|w| w[0] < w[1]), "{keys:?}");
    assert!(keys[0] > sp.m.order_key());
    assert_eq!(keys[3], key(O3, 230, 0));
    assert_eq!(n1.state(), &sp.expected());
    check(&n1);
}

#[test]
fn both_sides_converge_after_the_merge() {
    let sp = Split::table();
    for own in 1..=4 {
        let mut n = node(own);
        insert_all(&mut n, &sp.all());
        sp.provide(&mut n);
        assert_eq!(n.state(), &sp.expected(), "node {own}");
        assert_eq!(n.branch_side(), Some(&servers(&[1, 2, 3, 4])));
        check(&n);
    }
}

#[test]
fn merge_without_this_branch_is_inert() {
    let sp = Split::table();
    // A Merge whose sides are {1,2} and {3,4} applies on both. One of {3} and {4} does not
    // include node 1's branch: its result would drop node 1's history, so node 1 ignores it.
    let (_, r3) = side_ref(3, &[3], &[]);
    let (_, r4) = side_ref(4, &[4], &[]);
    let other = merge_event(O3, 9, 150, vec![r3, r4]);
    let mut n1 = node(1);
    insert_all(
        &mut n1,
        &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat(),
    );
    let before = n1.state().clone();
    n1.insert(other.clone());
    assert!(n1.branch.inert.contains(&other.id()) || n1.aside.contains_key(&other.id()));
    assert_eq!(n1.state(), &before);
    // A Merge naming this side but not covering its Partition (an older epoch) is inert too.
    let (blob, mut stale) = side_ref(1, &[1, 2], &sp.pre.iter().collect::<Vec<_>>());
    stale.side = servers(&[1, 2]);
    let (_, rb) = side_ref(3, &[3, 4], &[]);
    let stale_m = merge_event(O2, 9, 199, vec![stale, rb]);
    n1.insert(stale_m.clone());
    n1.provide_blob(blob);
    assert!(n1.branch.inert.contains(&stale_m.id()));
    assert_eq!(n1.state(), &before);
    check(&n1);
}

// ---- Concurrent Merges ----

/// A second Merge of the same sides by O3, stamped `at`, with B's blob only up to its Partition.
fn rival(sp: &Split, at: u64) -> Event {
    let Payload::Merge { sides } = &sp.m.payload else {
        unreachable!()
    };
    let mut sides = sides.clone();
    sides.reverse();
    merge_event(
        O3,
        4 + sp.b.iter().filter(|e| e.origin == O3).count() as u64,
        at,
        sides,
    )
}

#[test]
fn concurrent_merges_lower_stamp_wins_everywhere() {
    let sp = Split::new(vec![], vec![], |_| vec![]);
    let early = rival(&sp, M_AT - 5);
    for own in [1, 3] {
        let mut n = node(own);
        insert_all(&mut n, &sp.all());
        sp.provide(&mut n);
        assert!(!n.branch.inert.contains(&sp.m.id()));
        // The lower Merge arrives late: the applied one becomes inert, the node rewinds.
        let out = n.insert(early.clone());
        assert!(
            matches!(out, InsertOutcome::Rewound { .. } | InsertOutcome::Held),
            "{out:?}"
        );
        sp.provide(&mut n);
        assert!(n.branch.inert.contains(&sp.m.id()), "node {own}");
        assert!(n.branch.held_eff().iter().any(|f| f.id() == early.id()));
        assert_eq!(n.state(), &sp.expected());
        check(&n);
    }
}

#[test]
fn three_concurrent_merges_resolve_the_same_everywhere() {
    // Three sides {1,2}, {3,4}, {5,6}; each pair merges concurrently. The lowest stamp (B+C) wins, the
    // other two are inert everywhere: A stays alone, B and C converge.
    let pre = vec![
        connect(O1, 1, 10, 1, "u1"),
        connect(O3, 1, 12, 3, "u3"),
        connect(origin(5), 1, 14, 5, "u5"),
    ];
    let cut0: Vec<(OriginId, u64)> = vec![(O1, 1), (O3, 1), (origin(5), 1)];
    let others = |keep: &[OriginId]| -> Vec<(OriginId, u64)> {
        cut0.iter()
            .copied()
            .filter(|(o, _)| !keep.contains(o))
            .collect()
    };
    let pa = partition(O1, 2, 100, &[1, 2], &others(&[O1]));
    let pb = partition(O3, 2, 101, &[3, 4], &others(&[O3]));
    let pc = partition(origin(5), 2, 102, &[5, 6], &others(&[origin(5)]));
    let side = |own: u32, ids: &[u32], p: &Event| {
        let evs: Vec<&Event> = pre.iter().chain([p]).collect();
        side_ref(own, ids, &evs)
    };
    let (ba, ra) = side(1, &[1, 2], &pa);
    let (bb, rb) = side(3, &[3, 4], &pb);
    let (bc, rc) = side(5, &[5, 6], &pc);
    let m_ab = merge_event(O1, 3, 205, vec![ra.clone(), rb.clone()]);
    let m_bc = merge_event(O3, 3, 195, vec![rb, rc.clone()]);
    let m_ac = merge_event(origin(5), 3, 200, vec![ra, rc]);
    let blobs = [ba, bb, bc];
    let events = [
        pre.clone(),
        vec![pa, pb, pc, m_ab.clone(), m_bc.clone(), m_ac.clone()],
    ]
    .concat();
    let run = |own: u32, order: &[Event]| {
        let mut n = node(own);
        for e in order {
            n.insert(e.clone());
            for b in &blobs {
                n.provide_blob(b.clone());
            }
        }
        check(&n);
        n
    };
    let mut rev = events.clone();
    rev.reverse();
    for own in [1, 3, 5] {
        let a = run(own, &events);
        let b = run(own, &rev);
        assert_eq!(a.hash(), b.hash(), "node {own}: order independent");
        assert!(a.branch.inert.contains(&m_ab.id()) || !a.index.contains_key(&m_ab.id()));
        assert!(a.branch.inert.contains(&m_ac.id()) || !a.index.contains_key(&m_ac.id()));
    }
    let (n1, n3, n5) = (run(1, &events), run(3, &rev), run(5, &events));
    assert_eq!(n1.branch_side(), Some(&servers(&[1, 2])));
    assert_eq!(n3.branch_side(), Some(&servers(&[3, 4, 5, 6])));
    assert_eq!(n3.hash(), n5.hash());
    assert_eq!(n3.state(), &merge_sides(&blobs[1..]).state);
}

/// Three sides {1,2}, {3,4}, {5,6}. `y` merges A and B (lowest, valid); `x` merges B and C a little later and loses
/// to `y` (B overlaps, neither descends); `f`, by O1 on `y`'s branch, merges that branch with C: it descends from `y`
/// but not from `x`, so it conflicts with `x` and is valid only because `x` lost to `y`.
struct RivalChain {
    events: Vec<Event>,
    blobs: Vec<SideState>,
    y: Event,
    x: Event,
    f: Event,
}

fn rival_chain() -> RivalChain {
    let o5 = origin(5);
    let pre = vec![
        connect(O1, 1, 10, 1, "u1"),
        connect(O3, 1, 12, 3, "u3"),
        connect(o5, 1, 14, 5, "u5"),
    ];
    let cut0: Vec<(OriginId, u64)> = vec![(O1, 1), (O3, 1), (o5, 1)];
    let others = |keep: OriginId| -> Vec<(OriginId, u64)> {
        cut0.iter().copied().filter(|(o, _)| *o != keep).collect()
    };
    let pa = partition(O1, 2, 100, &[1, 2], &others(O1));
    let pb = partition(O3, 2, 101, &[3, 4], &others(O3));
    let pc = partition(o5, 2, 102, &[5, 6], &others(o5));
    let side = |own: u32, ids: &[u32], p: &Event| {
        let evs: Vec<&Event> = pre.iter().chain([p]).collect();
        side_ref(own, ids, &evs)
    };
    let (ba, ra) = side(1, &[1, 2], &pa);
    let (bb, rb) = side(3, &[3, 4], &pb);
    let (bc, rc) = side(5, &[5, 6], &pc);
    let y = merge_event(O1, 3, 195, vec![ra, rb.clone()]);
    // Emitted by a server in neither of its sides (7), so wherever it is inert it stays held aside, past any fold.
    let x = merge_event(origin(7), 1, 200, vec![rb, rc.clone()]);
    // The {1,2,3,4} branch `y` made, at node 1, as its side state.
    let mut n1 = node(1);
    insert_all(
        &mut n1,
        &[pre.clone(), vec![pa.clone(), pb.clone(), y.clone()]].concat(),
    );
    n1.provide_blob(ba.clone());
    n1.provide_blob(bb.clone());
    assert_eq!(n1.branch_id(), Some(y.id()));
    let by = SideState {
        state: n1.state().clone(),
    };
    let ry = SideRef {
        side: servers(&[1, 2, 3, 4]),
        cut: n1.applied_seq_vector(),
        max_stamp: y.stamp,
        hash: by.hash(),
    };
    let f = merge_event(O1, 4, 300, vec![ry, rc]);
    RivalChain {
        events: [pre, vec![pa, pb, pc, y.clone(), x.clone(), f.clone()]].concat(),
        blobs: vec![ba, bb, bc, by],
        y,
        x,
        f,
    }
}

/// Sim scenario `flapping_links` (`compaction changed the fence resolution`): folding `f` dropped
/// `y` from the log, and with it the reason `x` lost; `x` turned valid and, being lower, beat the folded `f`. The
/// dropped Merge stays an input of the concurrent-Merge rule (`Log::merge_skeletons`), so the fold changes nothing,
/// and `x` arriving only after the fold is inert as well.
#[test]
fn a_rival_that_lost_to_a_folded_merge_stays_inert() {
    let rc = rival_chain();
    for x_late in [false, true] {
        let mut n = node(3);
        for e in &rc.events {
            if x_late && e.id() == rc.x.id() {
                continue;
            }
            n.insert(e.clone());
            for b in &rc.blobs {
                n.provide_blob(b.clone());
            }
        }
        assert_eq!(n.branch_id(), Some(rc.f.id()), "x late: {x_late}");
        let before = n.state().clone();
        n.compact(rc.f.stamp, true);
        assert_eq!(n.counters().resolution_drift, 0, "x late: {x_late}");
        assert!(!n.base_fences.contains_key(&rc.y.id()), "y left the log");
        if x_late {
            let out = n.insert(rc.x.clone());
            assert!(
                !matches!(out, InsertOutcome::BaseConflict { .. }),
                "{out:?}"
            );
        }
        assert_eq!(n.branch_id(), Some(rc.f.id()), "x late: {x_late}");
        assert_eq!(n.branch_side(), Some(&servers(&[1, 2, 3, 4, 5, 6])));
        assert_eq!(n.state(), &before);
        assert_eq!(n.counters().base_conflicts, 0);
        check(&n);
    }
    // A server of C never holds `y` (`f` subsumes it there) and folds `f` before `x` reaches it: `x` arrives late
    // (stamped below the base frontier) and cannot make the folded `f` lose, although nothing it holds beats `x`.
    let mut n5 = node(5);
    for e in &rc.events {
        if e.origin.server.0 == 5 || e.id() == rc.f.id() || e.stamp.wall_ms < 100 {
            n5.insert(e.clone());
        }
    }
    for b in &rc.blobs {
        n5.provide_blob(b.clone());
    }
    assert_eq!(n5.branch_id(), Some(rc.f.id()));
    n5.compact(rc.f.stamp, true);
    let before = n5.state().clone();
    let out = n5.insert(rc.x.clone());
    assert!(
        !matches!(out, InsertOutcome::BaseConflict { .. }),
        "{out:?}"
    );
    assert_eq!(n5.branch_id(), Some(rc.f.id()));
    assert_eq!(n5.state(), &before);
    check(&n5);
}

/// Three sides {1,2}, {3,4}, {5,6}. `x` merges A and B (lower); `f`, by O5 a little later, merges B (the same side
/// state) and C at a later cut of C: they overlap in B and neither descends from the other, so `x` wins wherever both
/// are held. A C event follows `f`.
struct LateRival {
    events: Vec<Event>,
    blobs: Vec<SideState>,
    x: Event,
    f: Event,
    pc: Event,
}

fn late_rival() -> LateRival {
    let o5 = origin(5);
    let pre = vec![
        connect(O1, 1, 10, 1, "u1"),
        connect(O3, 1, 12, 3, "u3"),
        connect(o5, 1, 14, 5, "u5"),
    ];
    let cut0: Vec<(OriginId, u64)> = vec![(O1, 1), (O3, 1), (o5, 1)];
    let others = |keep: OriginId| -> Vec<(OriginId, u64)> {
        cut0.iter().copied().filter(|(o, _)| *o != keep).collect()
    };
    let pa = partition(O1, 2, 100, &[1, 2], &others(O1));
    let pb = partition(O3, 2, 101, &[3, 4], &others(O3));
    let pc = partition(o5, 2, 102, &[5, 6], &others(o5));
    let c1 = connect(o5, 3, 150, 6, "u6");
    let side = |own: u32, ids: &[u32], evs: &[&Event]| {
        let evs: Vec<&Event> = pre.iter().chain(evs.iter().copied()).collect();
        side_ref(own, ids, &evs)
    };
    let (ba, ra) = side(1, &[1, 2], &[&pa]);
    let (bb, rb) = side(3, &[3, 4], &[&pb]);
    let (bc, rc) = side(5, &[5, 6], &[&pc, &c1]);
    let x = merge_event(O1, 3, 195, vec![ra, rb.clone()]);
    let f = merge_event(o5, 4, 300, vec![rb, rc]);
    let post = probe(o5, 5, 320);
    LateRival {
        events: [
            pre,
            vec![pa, pb, pc.clone(), c1, x.clone(), f.clone(), post],
        ]
        .concat(),
        blobs: vec![ba, bb, bc],
        x,
        f,
        pc,
    }
}

/// Sim scenario `flapping_links` (a side state no fold of the audit reproduces): a node whose base passed
/// the lower Merge `x`'s stamp before `x` reached it, while the higher rival `f` was held but not final, kept `f` and
/// went on from it, while every node that held `x` in time followed `x`. A late Merge keeps only the Merges decided
/// when it came (stamped at or below the base frontier then) from losing to it; against `f`, still undecided, the
/// lower Merge wins as everywhere else.
#[test]
fn a_late_merge_beats_a_rival_that_was_not_final_when_it_came() {
    let lr = late_rival();
    let run = |own: u32, fold_at: Option<u64>| {
        let mut n = node(own);
        for e in lr.events.iter().filter(|e| e.id() != lr.x.id()) {
            n.insert(e.clone());
            for b in &lr.blobs {
                n.provide_blob(b.clone());
            }
        }
        assert_eq!(n.branch_id(), Some(lr.f.id()), "node {own}: on f before x");
        if let Some(w) = fold_at {
            n.compact(st(O1, w), true);
            assert!(n.base_frontier() >= lr.x.stamp, "x arrives late");
        }
        let out = n.insert(lr.x.clone());
        for b in &lr.blobs {
            n.provide_blob(b.clone());
        }
        (n, out)
    };
    // Held in time, `x` wins on node 5 and `f` is inert: node 5 stays on C's Partition (`x` leaves it out).
    let mut reference = node(5);
    insert_all(&mut reference, &lr.events);
    for b in &lr.blobs {
        reference.provide_blob(b.clone());
    }
    assert!(reference.branch.inert.contains(&lr.f.id()));
    assert_eq!(reference.branch_id(), Some(lr.pc.id()));
    // Base past `x`, below `f`: `x` is late but `f` was undecided, so the outcome is the reference's.
    let (n5, out) = run(5, Some(250));
    assert!(n5.late_merges.contains(&lr.x.id()), "{out:?}");
    assert!(
        n5.branch.inert.contains(&lr.f.id()),
        "f loses to the lower x"
    );
    assert_eq!(n5.branch_id(), Some(lr.pc.id()));
    assert_eq!(n5.state(), reference.state());
    assert_eq!(n5.counters().base_conflicts, 0);
    check(&n5);
    // Base past `f` as well: `f` was final when `x` came and stays effective.
    let (n5f, out) = run(5, Some(310));
    assert!(
        !matches!(out, InsertOutcome::BaseConflict { .. }),
        "{out:?}"
    );
    assert_eq!(n5f.branch_id(), Some(lr.f.id()));
    check(&n5f);
    // Node 3 (B, named by both): `x` names its branch below the base, which contradicts it: rule R (the node
    // rebuilds on `BelowBase` and `BaseConflict` alike). The rebuild from the full history (a fresh log, nothing
    // late) follows `x`, as a node that held it in time does.
    let (_, out) = run(3, Some(250));
    assert!(
        matches!(
            out,
            InsertOutcome::BelowBase | InsertOutcome::BaseConflict { .. }
        ),
        "{out:?}"
    );
    let mut rebuilt = Log::from_snapshot(
        State::new(),
        Stamp::ZERO,
        BTreeMap::new(),
        Vec::new(),
        lr.events.clone(),
    )
    .and_then(|l| l.with_own_server(ServerId(3)))
    .expect("rebuild");
    for b in &lr.blobs {
        rebuilt.provide_blob(b.clone());
    }
    let (in_time, _) = run(3, None);
    assert_eq!(in_time.branch_id(), Some(lr.x.id()));
    assert_eq!(rebuilt.branch_id(), Some(lr.x.id()));
    assert_eq!(rebuilt.state(), in_time.state());
}

/// A node folded `f` and then got the lower rival `x` late (`f` was final when it came): `f` stays effective and `x`
/// is held. Its snapshot does not say `x` came late; a server joining from it (the provider itself after a restart, or
/// server 6, C's other server, for which `f` is effective too) judged `x` valid, made the folded `f` lose and refused the snapshot as a base conflict
/// (`snapshot_mismatches`), although its state was the provider's. `x` conflicts with the folded `f`, so it came late
/// at the provider and is late in the loaded log.
#[test]
fn a_snapshot_keeps_a_folded_merge_against_a_rival_that_came_late() {
    let lr = late_rival();
    let mut provider = node(5);
    for e in lr.events.iter().filter(|e| e.id() != lr.x.id()) {
        provider.insert(e.clone());
    }
    for b in &lr.blobs {
        provider.provide_blob(b.clone());
    }
    provider.compact(st(O1, 310), true);
    assert!(provider.base_frontier() >= lr.f.stamp, "f is folded");
    provider.insert(lr.x.clone());
    assert!(provider.late_merges.contains(&lr.x.id()));
    assert_eq!(provider.branch_id(), Some(lr.f.id()));
    let events = provider.snapshot_events();
    assert!(events.iter().any(|e| e.id() == lr.x.id()), "x is held");

    for own in [5, 6] {
        let mut joiner = Log::from_snapshot_for(
            rules::SUPPORTED_MAX_RULES,
            provider.base_state().clone(),
            provider.base_frontier(),
            provider.base_seq().clone(),
            provider.base_fences(),
            events.clone(),
            ServerId(own),
            Some(ServerId(5)),
        )
        .unwrap_or_else(|e| panic!("server {own}: the snapshot loads: {e:?}"));
        for b in provider.blobs() {
            joiner.provide_blob(b.clone());
        }
        assert!(joiner.late_merges.contains(&lr.x.id()), "server {own}");
        assert_eq!(joiner.branch_id(), Some(lr.f.id()), "server {own}");
        assert_eq!(joiner.hash(), provider.hash(), "server {own}");
        check(&joiner);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Finding of the scenario oracle (`flapping_links`): whether a Merge is effective must not depend on the
    /// order rival Merges arrive in, nor on compaction in between. Every arrival order of the rival chain (`y` lowest
    /// and valid, `x` its losing rival, `f` descending from `y` and conflicting with `x`), with side states at any
    /// point and a fold at `f`'s stamp after any prefix, ends on `f` on every server of its sides with one state.
    #[test]
    fn rival_merges_resolve_the_same_in_any_order(
        perm in Just((0..9usize).collect::<Vec<_>>()).prop_shuffle(),
        fold_after in 0usize..9,
        own in prop::sample::select(vec![1u32, 3, 5]),
    ) {
        let rc = rival_chain();
        prop_assert_eq!(rc.events.len(), perm.len());
        let order: Vec<&Event> = perm.iter().map(|i| &rc.events[*i]).collect();
        let mut reference = node(own);
        insert_all(&mut reference, &rc.events);
        for b in &rc.blobs {
            reference.provide_blob(b.clone());
        }
        prop_assert_eq!(reference.branch_id(), Some(rc.f.id()));
        let mut n = node(own);
        for (i, e) in order.iter().enumerate() {
            n.insert((*e).clone());
            for b in &rc.blobs {
                n.provide_blob(b.clone());
            }
            if i == fold_after && n.branch_id() == Some(rc.f.id()) {
                n.compact(rc.f.stamp, true);
            }
        }
        prop_assert_eq!(n.counters().resolution_drift, 0);
        prop_assert_eq!(n.counters().base_conflicts, 0);
        prop_assert_eq!(n.branch_id(), Some(rc.f.id()));
        prop_assert_eq!(n.state(), reference.state());
        check(&n);
    }
}

/// Sim scenario `flapping_links`: a Partition of one side, keyed before the Merge that heals that side but
/// beyond the Merge's cut (its emitter split off while the side's state was being merged), would leave the Merge
/// inert on the servers it names and applied everywhere else (half a heal). The Merge takes the side as its cut saw
/// it: the Partition is taken back (inert) on every server, in any arrival order, and the node it left out later
/// partitions again from the merged branch if it still has to.
#[test]
fn a_heal_takes_back_a_partition_beyond_its_cut() {
    let sp = Split::new(vec![], vec![], |_| vec![]);
    let Payload::Merge { sides } = &sp.m.payload else {
        unreachable!()
    };
    assert_eq!(sides[0].cut[&O2], 2, "O2's Partition is beyond the cut");
    // Server 2 partitions to itself just before the Merge (its cut covers its side's Partition).
    let p2 = partition(
        O2,
        3,
        M_AT - 10,
        &[2],
        &[(O1, 3), (O2, 2), (O3, 2), (O4, 2)],
    );
    for own in [1, 2, 3] {
        for p_first in [true, false] {
            let mut n = node(own);
            insert_all(&mut n, &sp.all());
            if p_first {
                n.insert(p2.clone());
                sp.provide(&mut n);
            } else {
                sp.provide(&mut n);
                n.insert(p2.clone());
            }
            assert_eq!(n.branch_id(), Some(sp.m.id()), "node {own}");
            assert!(n.branch.inert.contains(&p2.id()), "node {own}");
            assert_eq!(n.branch_side(), Some(&servers(&[1, 2, 3, 4])));
            assert_eq!(n.state(), &sp.expected(), "node {own}");
            check(&n);
        }
    }
    // A checkpoint (one side) takes nothing back: the split stands and the checkpoint is inert on server 2.
    let side_a: Vec<&Event> = sp.pre.iter().chain([&sp.pa]).collect();
    let (blob, cp) = checkpoint(&[1, 2], &side_a, M_AT);
    let mut n2 = node(2);
    insert_all(
        &mut n2,
        &[&sp.pre[..], &[sp.pa.clone(), p2.clone(), cp.clone()]].concat(),
    );
    n2.provide_blob(blob);
    assert_eq!(n2.branch_id(), Some(p2.id()));
    assert!(n2.branch.inert.contains(&cp.id()));
    check(&n2);
}

/// `flapping_links` and the oracle's finding: a node can hold a Merge ahead of its origin's earlier events
/// (delivery inserts a Merge at once), and a cut taken then leaves the Merge out, so a Partition or side state with
/// that cut would not be recognised as of this branch. `Log::uncovered_fences` reports it until the gap is filled;
/// the node waits for it before it partitions or offers its side state.
#[test]
fn a_cut_taken_ahead_of_a_merges_origin_leaves_it_out() {
    let sp = Split::table();
    let side_a: Vec<&Event> = sp.pre.iter().chain([&sp.pa]).chain(&sp.a).collect();
    let side_b: Vec<&Event> = sp.pre.iter().chain([&sp.pb]).chain(&sp.b).collect();
    let (blob_a, ref_a) = side_ref(1, &[1, 2], &side_a);
    let (blob_b, ref_b) = side_ref(3, &[3, 4], &side_b);
    let c = ref_a.cut[&O1];
    let x1 = probe(O1, c + 1, 150);
    let m = merge_event(O1, c + 2, M_AT, vec![ref_a, ref_b]);
    let mut n3 = node(3);
    insert_all(
        &mut n3,
        &[&sp.pre[..], &[sp.pa.clone(), sp.pb.clone()], &sp.b[..]].concat(),
    );
    n3.insert(m.clone());
    n3.provide_blob(blob_a);
    n3.provide_blob(blob_b);
    assert_eq!(n3.branch_id(), Some(m.id()));
    assert_eq!(n3.uncovered_fences(&n3.held_seq_vector()), vec![m.id()]);
    assert_eq!(n3.uncovered_fences(&n3.applied_seq_vector()), vec![m.id()]);
    n3.insert(x1);
    assert_eq!(n3.uncovered_fences(&n3.held_seq_vector()), vec![]);
    assert_eq!(n3.uncovered_fences(&n3.applied_seq_vector()), vec![]);
    check(&n3);
}

// ---- Missing blobs ----

#[test]
fn missing_blob_stalls_and_resumes() {
    let sp = Split::table();
    let mut n1 = node(1);
    insert_all(
        &mut n1,
        &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat(),
    );
    let before = n1.state().clone();
    assert_eq!(n1.insert(sp.m.clone()), InsertOutcome::Held);
    let stall = n1.blob_stall().expect("stalled");
    assert_eq!(stall.merge, sp.m.order_key());
    assert_eq!(stall.missing.len(), 2);
    assert_eq!(stall.cap, st(O2, 115));
    // Later events are held, not applied; earlier ones still apply.
    assert_eq!(n1.insert(sp.post[3].clone()), InsertOutcome::Held);
    assert_eq!(n1.state(), &before);
    // A blob nobody references is refused.
    assert!(!n1.provide_blob(SideState {
        state: State::new()
    }));
    assert!(n1.provide_blob(sp.blobs[0].clone()));
    assert_eq!(
        n1.blob_stall().expect("still stalled").missing,
        vec![sp.blobs[1].hash()]
    );
    assert_eq!(n1.state(), &before);
    // Compaction never folds past the stall.
    n1.compact(st(O4, 1000), false);
    assert!(n1.base_frontier() <= stall.cap);
    assert!(n1.provide_blob(sp.blobs[1].clone()));
    assert_eq!(n1.blob_stall(), None);
    assert!(n1.missing_blobs().is_empty());
    let expected = fold_sorted(&merge_sides(&sp.blobs).state, &sp.post[3..]);
    assert_eq!(n1.state(), &expected);
    check(&n1);
}

/// An event of the other side, subsumed by a Merge that still waits for its side states, is not applied although
/// the frontier cap is past its own stamp: `applied_by` names the Merge's stamp, which the cap stays below. Events
/// ordered after the Merge, and any event before the first Merge, are applied by their own stamps.
#[test]
fn applied_by_names_the_merge_that_takes_an_event_in() {
    let sp = Split::table();
    let mut n1 = node(1);
    let erin = st(O3, 112);
    assert_eq!(n1.applied_by(erin), erin);
    insert_all(
        &mut n1,
        &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat(),
    );
    assert_eq!(n1.applied_by(erin), erin, "no Merge yet");
    assert_eq!(n1.insert(sp.m.clone()), InsertOutcome::Held);
    let stall = n1.blob_stall().expect("stalled");
    let m_at = sp.m.order_key().stamp;
    assert!(stall.cap >= erin && stall.cap < m_at);
    assert_eq!(n1.applied_by(erin), m_at);
    // Placed right after the Merge (stamped before it, above the cut).
    assert_eq!(n1.applied_by(st(O3, 190)), m_at);
    let gina = sp.post[3].stamp;
    assert!(gina > m_at);
    assert_eq!(n1.applied_by(gina), gina);
    sp.provide(&mut n1);
    assert_eq!(n1.blob_stall(), None);
    assert_eq!(
        n1.applied_by(erin),
        m_at,
        "applied, still bounded by the Merge"
    );
}

// ---- Node-facing accessors ----

#[test]
fn branch_id_and_foreign_limits_follow_the_effective_fences() {
    let sp = Split::table();
    let mut n1 = node(1);
    insert_all(&mut n1, &sp.pre);
    assert_eq!(n1.branch_id(), None);
    assert_eq!(n1.foreign_above(O3), None);
    insert_all(&mut n1, &[sp.pa.clone(), sp.pb.clone()]);
    // B's Partition is inert here: the branch is A's.
    assert_eq!(n1.branch_id(), Some(sp.pa.id()));
    assert_eq!(n1.foreign_above(O3), Some(2));
    assert_eq!(n1.foreign_above(O4), Some(2));
    assert_eq!(n1.foreign_above(O2), None);
    let mut n3 = node(3);
    insert_all(
        &mut n3,
        &[&sp.pre[..], &[sp.pa.clone(), sp.pb.clone()]].concat(),
    );
    assert_eq!(n3.branch_id(), Some(sp.pb.id()));
    assert_eq!(n3.foreign_above(O1), Some(2));
    // After the Merge both sides follow it and nothing is foreign.
    for n in [&mut n1, &mut n3] {
        insert_all(n, &sp.all());
        sp.provide(n);
        assert_eq!(n.branch_id(), Some(sp.m.id()));
        assert_eq!(n.foreign_above(O3), None);
        assert_eq!(n.foreign_above(O1), None);
        let cut = match &sp.m.payload {
            Payload::Merge { sides } => sides[1].cut[&O3],
            _ => unreachable!(),
        };
        assert_eq!(n.subsumed().get(&O3), Some(&cut));
        for b in &sp.blobs {
            assert_eq!(n.blob(&b.hash()), Some(b));
        }
        assert_eq!(n.blobs().count(), 2);
    }
}

#[test]
fn applied_seq_vector_stops_at_foreign_events() {
    let sp = Split::table();
    let mut n1 = node(1);
    insert_all(
        &mut n1,
        &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat(),
    );
    // B's post-Partition events are held (contiguously) but foreign: not in the state.
    insert_all(&mut n1, &[std::slice::from_ref(&sp.pb), &sp.b[..]].concat());
    let held = n1.held_seq_vector();
    let applied = n1.applied_seq_vector();
    assert_eq!(held[&O3], 4);
    assert_eq!(applied[&O3], 2);
    assert_eq!(applied[&O4], 2);
    assert_eq!(applied[&O1], held[&O1]);
    assert_eq!(applied[&O2], held[&O2]);
    // A blob of this state at this cut is exactly `side_ref`'s.
    let side_a: Vec<&Event> = sp.pre.iter().chain([&sp.pa]).chain(&sp.a).collect();
    assert_eq!(applied, cut_of(&side_a));
}

#[test]
fn subsumed_ranges_of_a_final_merge_are_not_pruned() {
    let sp = Split::table();
    for own in [1, 3] {
        let mut n = node(own);
        insert_all(&mut n, &sp.all());
        sp.provide(&mut n);
        // Archived: everything this branch held is still servable; the other branch's split-era events were
        // never held, but the Merge covers them.
        n.compact(sp.m.stamp, true);
        assert_eq!(n.pruned(), BTreeMap::new(), "node {own}");
        // The cover survives a reload with the own server.
        let n = n.with_own_server(ServerId(own)).expect("reload");
        assert_eq!(n.pruned(), BTreeMap::new(), "node {own}");
    }
    // Without the archive, the own branch's events are pruned as before.
    let mut n = node(1);
    insert_all(&mut n, &sp.all());
    sp.provide(&mut n);
    n.compact(sp.m.stamp, false);
    let cut = match &sp.m.payload {
        Payload::Merge { sides } => sides[0].cut[&O1],
        _ => unreachable!(),
    };
    assert_eq!(n.pruned().get(&O1), Some(&(cut + 1)), "M itself is O1's");
}

/// The other branch excluded an old incarnation (Exclude remains for those) while split: on this branch that
/// Exclude is held aside, and not a resolution input (a node that never received it must resolve the same). Folding
/// the Merge that subsumes it drops it and leaves the resolution unchanged (a fold drift found by the
/// all-faults sim suites, was this Exclude counting while held aside).
#[test]
fn folding_a_merge_drops_the_subsumed_fences_of_the_other_branch() {
    let old = OriginId {
        server: ServerId(4),
        incarnation: Incarnation(0),
    };
    let sp = Split::new(
        vec![probe(O1, 4, 110)],
        vec![exclude(O3, 4, 112, old, 1, 2, 3)],
        |_| Vec::new(),
    );
    let mut n1 = node(1);
    insert_all(&mut n1, &sp.all());
    sp.provide(&mut n1);
    let ex = sp.b[0].id();
    assert!(n1.contains(ex.0, ex.1));
    assert!(
        n1.fences.closed.is_empty(),
        "the held-aside Exclude does not count"
    );
    n1.compact(sp.m.stamp, false);
    assert!(n1.fences.closed.is_empty(), "the fold kept the resolution");
    assert_eq!(n1.counters().resolution_drift, 0);
    assert!(!n1.base_fences().iter().any(|f| f.id() == ex));
    assert_eq!(n1.state(), &sp.expected());
    check(&n1);
}

/// Side B excluded an old incarnation while split, side A never held that Exclude. After the Merge every node must
/// place the old incarnation's late events and any Readmit of it the same: the fences before a Merge of two sides are
/// no input after it (a new fence segment), and the merged state carries no exclusion. Were B to keep the old
/// incarnation closed after the Merge and A not, A's Readmit would be effective on B and inert on A: equal seq
/// vectors, different state hashes. The Merge's cut names the restarted server's newer incarnation, so the dead one's
/// late event is foreign on every node.
#[test]
fn fences_before_a_merge_do_not_place_events_after_it() {
    let old = OriginId {
        server: ServerId(4),
        incarnation: Incarnation(0),
    };
    let restarted = ev(
        O3,
        4,
        111,
        Payload::ServerRestarted {
            server: ServerId(4),
            old_incarnation: Incarnation(0),
        },
    );
    let sp = Split::new(
        vec![probe(O1, 4, 110)],
        vec![restarted, exclude(O3, 5, 112, old, 0, 2, 3)],
        |m_seq| {
            vec![
                // A late event of the old incarnation, after the Merge's cut (nothing of it below).
                probe(old, 1, 205),
                // A's leader readmits it after the Merge, as the B-side exclusion was in B's blob.
                readmit(O1, m_seq + 1, 210, old, 1, 1),
            ]
        },
    );
    assert!(sp.blobs[1].state.excluded.contains_key(&old));
    assert!(
        sp.expected().excluded.is_empty(),
        "a Merge carries no exclusion"
    );
    let post: Vec<Event> = sp
        .post
        .iter()
        .filter(|e| e.origin != old)
        .cloned()
        .collect();
    let expected = fold_sorted(&merge_sides(&sp.blobs).state, &post);
    let mut states = Vec::new();
    for own in [1, 3] {
        let mut n = node(own);
        // B's nodes hold the Exclude on their branch; A's never see it.
        let events: Vec<Event> = sp
            .all()
            .into_iter()
            .filter(|e| own == 3 || e.id() != sp.b[1].id())
            .collect();
        insert_all(&mut n, &events);
        sp.provide(&mut n);
        assert!(
            !n.is_applied(old, 1),
            "node {own}: the dead incarnation's late event is foreign"
        );
        assert!(n.unplaced_counts().is_empty(), "node {own}");
        assert_eq!(n.state(), &expected, "node {own}");
        n.compact(st(O1, 300), true);
        assert_eq!(n.state(), &expected, "node {own} after the fold");
        assert_eq!(n.counters().resolution_drift, 0);
        check(&n);
        states.push(n.state().clone());
    }
    assert_eq!(states[0], states[1]);
}

/// A member excluded another's current incarnation (the buffer limit). A branch fence of the excluded origin beyond
/// the cutoff must still be effective: an Exclude does not unplace a `Partition` or `Merge` (else the other side's
/// Merge would stay unplaced and the node never leave its branch).
#[test]
fn an_exclude_does_not_unplace_a_branch_fence() {
    let mut n3 = Log::new(State::new())
        .with_own_server(ServerId(3))
        .expect("empty");
    insert_all(
        &mut n3,
        &[
            probe(O1, 1, 10),
            exclude(O3, 1, 20, O1, 1, 1, 3),
            probe(O1, 2, 40),
            partition(O1, 3, 50, &[1, 3], &[(O1, 2), (O3, 2)]),
        ],
    );
    assert_eq!(n3.effective_cutoff(O1), Some(1), "the Exclude stays");
    assert!(!n3.is_applied(O1, 2), "O1's events beyond it are unplaced");
    assert_eq!(
        n3.branch_side(),
        Some(&servers(&[1, 3])),
        "its Partition is not"
    );
    assert_eq!(n3.branch_id(), Some((O1, 3)));
    check(&n3);
}

/// An inert branch fence of an excluded origin stays
/// with that origin's other events (unplaced) until a Readmit places it. Placed at its own key, it was folded and left
/// the log while the events before it were still unplaced, so the later Readmit waited for it for good.
#[test]
fn an_inert_branch_fence_of_an_excluded_origin_waits_for_its_readmit() {
    let mut n1 = node(1);
    insert_all(
        &mut n1,
        &[
            probe(O2, 1, 10),
            exclude(O1, 1, 20, O2, 1, 1, 1),
            probe(O2, 2, 30),
            partition(O2, 3, 40, &[2], &[(O1, 1), (O2, 2)]),
            probe(O2, 4, 50),
            probe(O1, 2, 60),
        ],
    );
    assert!(!n1.is_applied(O2, 3), "the inert Partition is unplaced");
    n1.compact(st(O1, 60), true);
    n1.insert(readmit(O1, 3, 70, O2, 2, 4));
    assert_eq!(n1.stall(), None);
    assert!(n1.is_applied(O2, 4));
    assert_eq!(n1.branch_side(), None, "the Partition stays inert");
    check(&n1);
}

/// Sim scenario `flapping_links` (`compaction changed the fence resolution`): after the Merge, a node partitions
/// with a cut taken before it held the Merge (older than the Merge's own seq). Folding the Merge must not make that
/// Partition a base conflict: the seqs it leaves out are in the Merge's state or are the Merge itself. The Partition
/// was emitted on the branch before the Merge, so it is inert on the Merge's branch (its cut does not cover the Merge,
/// split-semantics.md), folded first or not.
#[test]
fn a_partition_with_a_cut_older_than_a_folded_merge_is_no_base_conflict() {
    let sp = Split::table();
    let m_seq = sp.m.seq;
    let p2 = partition(
        O2,
        5,
        230,
        &[2, 3, 4],
        &[(O1, m_seq - 2), (O2, 4), (O3, 5), (O4, 4)],
    );
    for fold_first in [false, true] {
        let mut n2 = node(2);
        insert_all(&mut n2, &sp.all());
        sp.provide(&mut n2);
        if fold_first {
            n2.compact(sp.m.stamp, true);
            assert!(
                !matches!(n2.insert(p2.clone()), InsertOutcome::BaseConflict { .. }),
                "insert after the fold"
            );
        } else {
            n2.insert(p2.clone());
            n2.compact(sp.m.stamp, true);
        }
        assert_eq!(
            n2.counters().resolution_drift,
            0,
            "fold first: {fold_first}"
        );
        assert_eq!(n2.counters().base_conflicts, 0, "fold first: {fold_first}");
        assert_eq!(n2.branch_side(), Some(&servers(&[1, 2, 3, 4])));
        assert_eq!(n2.branch_id(), Some(sp.m.id()));
        check(&n2);
    }
}

/// A Readmit (of an old incarnation) whose range reaches past the cut of the Partition that later left its
/// target's server out must not stall this branch: those seqs are foreign here and never fetched.
#[test]
fn a_readmit_does_not_wait_for_foreign_events() {
    let old = OriginId {
        server: ServerId(2),
        incarnation: Incarnation(0),
    };
    let restarted = ev(
        O1,
        1,
        10,
        Payload::ServerRestarted {
            server: ServerId(2),
            old_incarnation: Incarnation(0),
        },
    );
    let mut n1 = node(1);
    insert_all(
        &mut n1,
        &[
            probe(old, 1, 5),
            restarted,
            exclude(O1, 2, 20, old, 1, 1, 1),
            probe(old, 2, 21),
            readmit(O1, 3, 30, old, 2, 3),
            partition(O1, 4, 40, &[1, 3], &[(old, 2), (O1, 3)]),
            probe(O1, 5, 50),
        ],
    );
    assert_eq!(n1.branch_side(), Some(&servers(&[1, 3])));
    assert_eq!(n1.stall(), None, "old:3 is foreign here");
    assert!(n1.is_applied(O1, 5));
    check(&n1);
}

/// A Partition emitted with a cut older than the Partition its node then follows (the "stale" shape that once made
/// its emitter's earlier events foreign while the fence applied) is inert: its cut does not cover the fence
/// that established the branch (split-semantics.md). Folding keeps everything applied and claims
/// nothing as pruned.
#[test]
fn a_partition_older_than_the_branch_it_lands_on_is_inert() {
    let sp = Split::table();
    let p2 = partition(O2, 3, 105, &[2], &[(O1, 1), (O3, 2), (O4, 2)]);
    let mut n2 = node(2);
    insert_all(
        &mut n2,
        &[&sp.pre[..], &[sp.pa.clone(), p2.clone()]].concat(),
    );
    assert_eq!(n2.branch_side(), Some(&servers(&[1, 2])));
    assert!(n2.branch.inert.contains(&p2.id()));
    assert!(n2.is_applied(O1, 2), "O1's probe stays on this branch");
    n2.compact(st(O2, 150), true);
    assert_eq!(n2.pruned(), BTreeMap::new());
    assert_eq!(n2.base_seq()[&O1], 3);
    assert!(n2.contains(O1, 3) && n2.is_applied(O1, 3));
    assert_eq!(n2.insert(sp.pa.clone()), InsertOutcome::Duplicate);
    assert_eq!(n2.counters().resolution_drift, 0);
    check(&n2);
}

/// A Merge arrives out of its origin's order at a node that partitioned to itself after the Merge's stamp with a cut
/// from before it (it did not hold the Merge yet). That Partition was emitted on the branch before the Merge and is
/// inert once the Merge is held: the node follows the Merge, the Merge's origin's events between its blob cut and the
/// Merge are placed after it, and folding claims nothing as pruned.
#[test]
fn a_merge_arriving_after_a_stale_own_partition_takes_the_node_in() {
    let sp = Split::table();
    let side_a: Vec<&Event> = sp.pre.iter().chain([&sp.pa]).chain(&sp.a).collect();
    let side_b: Vec<&Event> = sp.pre.iter().chain([&sp.pb]).chain(&sp.b).collect();
    let (blob_a, ref_a) = side_ref(1, &[1, 2], &side_a);
    let (blob_b, ref_b) = side_ref(3, &[3, 4], &side_b);
    let c = ref_a.cut[&O1];
    // O1 goes on after its blob was taken, then merges.
    let x1 = probe(O1, c + 1, 150);
    let x2 = probe(O1, c + 2, 160);
    let m = merge_event(O1, c + 3, M_AT, vec![ref_a, ref_b]);
    // Node 3 partitions to itself after the Merge's stamp, holding O1 only up to its first partition's cut.
    let p3 = partition(
        O3,
        side_b
            .iter()
            .filter(|e| e.origin == O3)
            .map(|e| e.seq)
            .max()
            .unwrap_or(0)
            + 1,
        250,
        &[3],
        &[(O1, 2), (O2, 2), (O3, 4), (O4, 3)],
    );
    for archive in [true, false] {
        let mut n3 = node(3);
        insert_all(
            &mut n3,
            &[&sp.pre[..], &[sp.pa.clone(), sp.pb.clone()], &sp.b[..]].concat(),
        );
        assert_eq!(n3.insert(p3.clone()), InsertOutcome::Applied);
        assert_eq!(n3.branch_side(), Some(&servers(&[3])));
        n3.insert(m.clone());
        n3.provide_blob(blob_a.clone());
        n3.provide_blob(blob_b.clone());
        assert_eq!(n3.branch_id(), Some(m.id()));
        assert!(n3.branch.inert.contains(&p3.id()));
        // O1's events between its blob cut and the Merge follow the Merge.
        assert!(matches!(
            n3.insert(x1.clone()),
            InsertOutcome::Applied | InsertOutcome::Rewound { .. }
        ));
        assert!(matches!(
            n3.insert(x2.clone()),
            InsertOutcome::Applied | InsertOutcome::Rewound { .. }
        ));
        n3.compact(st(O3, 300), archive);
        if archive {
            assert_eq!(n3.pruned(), BTreeMap::new());
        }
        assert!(n3.base_seq()[&O1] >= c + 3, "archive {archive}");
        assert!(n3.is_applied(O1, c + 1) && n3.is_applied(O1, c + 3));
        assert_eq!(n3.insert(m.clone()), InsertOutcome::Duplicate);
        assert_eq!(n3.insert(x1.clone()), InsertOutcome::Duplicate);
        assert_eq!(n3.branch_side(), Some(&servers(&[1, 2, 3, 4])));
        assert_eq!(n3.counters().resolution_drift, 0);
        check(&n3);
    }
}

// ---- Rebuild and finality ----

#[test]
fn compacting_past_a_final_merge_rebuilds_the_log() {
    let sp = Split::table();
    let mut n1 = node(1);
    insert_all(&mut n1, &sp.all());
    sp.provide(&mut n1);
    let hash = n1.hash();
    // Final: W >= M.stamp. The branch log (everything before M and the post-cut events moved to M) goes.
    n1.compact(sp.m.stamp, false);
    assert_eq!(n1.hash(), hash);
    assert_eq!(n1.base_frontier(), sp.m.stamp);
    assert_eq!(n1.uncompacted_len(), 2, "only the events after M remain");
    let branch_fences: Vec<EventId> = n1
        .base_fences
        .values()
        .filter(|e| e.is_branch_fence())
        .map(|e| e.id())
        .collect();
    assert_eq!(
        branch_fences,
        vec![sp.m.id()],
        "M alone defines the base's branch"
    );
    assert!(n1.blobs.is_empty(), "blobs of a final Merge are dropped");
    for (o, c) in [(O1, 5), (O2, 4), (O3, 5), (O4, 3)] {
        assert!(n1.base_seq[&o] >= c, "{o:?} covered");
    }
    // Late arrivals of either branch are duplicates now.
    assert_eq!(n1.insert(sp.b[0].clone()), InsertOutcome::Duplicate);
    assert_eq!(n1.insert(sp.a[0].clone()), InsertOutcome::Duplicate);
    check(&n1);
    // The same log rebuilt from the merged state: base = state after M (and the events it moved), M's cut covered.
    let rebuilt = Log::from_snapshot(
        n1.base_state().clone(),
        sp.m.stamp,
        n1.base_seq().clone(),
        vec![sp.m.clone()],
        sp.post[2..].to_vec(),
    )
    .and_then(|l| l.with_own_server(ServerId(3)))
    .expect("rebuild loads");
    assert_eq!(rebuilt.hash(), hash);
    assert_eq!(rebuilt.branch_side(), Some(&servers(&[1, 2, 3, 4])));
    // A later partition still works on the rebuilt base.
    let mut n1b = rebuilt;
    let mut cut = n1b.held_seq_vector();
    cut.retain(|o, _| o.server == ServerId(1) || o.server == ServerId(2));
    let p2 = partition(O3, 6, 300, &[3, 4], &cut.into_iter().collect::<Vec<_>>());
    assert_eq!(n1b.insert(p2), InsertOutcome::Applied);
    assert_eq!(n1b.branch_side(), Some(&servers(&[3, 4])));
    check(&n1b);
}

#[test]
fn snapshot_of_a_split_log_round_trips() {
    let sp = Split::table();
    let mut n1 = node(1);
    insert_all(&mut n1, &sp.all());
    n1.compact(st(O2, 150), true);
    assert!(n1.base_fences.contains_key(&sp.pa.id()));
    let loaded = Log::from_snapshot(
        n1.base_state().clone(),
        n1.base_frontier(),
        n1.base_seq().clone(),
        n1.base_fences(),
        n1.snapshot_events(),
    )
    .and_then(|l| l.with_own_server(ServerId(1)))
    .expect("loads");
    assert_eq!(loaded.hash(), n1.hash());
    assert_eq!(loaded.aside, n1.aside);
    assert_eq!(loaded.blob_stall(), n1.blob_stall());
}

// ---- Checkpoints ----

/// Every origin connects a user and probes once: the history of a network that never partitioned.
fn unsplit() -> Vec<Event> {
    vec![
        connect(O1, 1, 10, 1, "u1"),
        connect(O2, 1, 11, 2, "u2"),
        connect(O3, 1, 12, 3, "u3"),
        connect(O4, 1, 13, 4, "u4"),
        probe(O1, 2, 20),
        probe(O3, 2, 21),
    ]
}

/// A checkpoint: a single-side Merge by `O1` at `wall_ms` over `events` (the leader's applied state).
fn checkpoint(side: &[u32], events: &[&Event], wall_ms: u64) -> (SideState, Event) {
    let (blob, r) = side_ref(1, side, events);
    let seq = events
        .iter()
        .filter(|e| e.origin == O1)
        .map(|e| e.seq)
        .max()
        .unwrap_or(0)
        + 1;
    (blob, merge_event(O1, seq, wall_ms, vec![r]))
}

#[test]
fn checkpoint_of_a_never_partitioned_branch_applies_on_every_member() {
    let pre = unsplit();
    let refs: Vec<&Event> = pre.iter().collect();
    let (blob, m) = checkpoint(&[1, 2, 3, 4], &refs, 100);
    let post = [probe(O2, 2, 150), nick(O4, 2, 160, 4, "v4")];
    for own in [1, 2, 3, 4] {
        let mut n = node(own);
        insert_all(&mut n, &pre);
        let before = n.state().clone();
        assert_eq!(n.branch_side(), None, "never partitioned");
        assert_eq!(
            n.insert(m.clone()),
            InsertOutcome::Held,
            "waits for its blob"
        );
        assert!(n.provide_blob(blob.clone()));
        // A checkpoint changes nothing: a single side's merge is that side's state.
        assert_eq!(n.state(), &before, "node {own}");
        assert_eq!(n.branch_id(), Some(m.id()));
        assert_eq!(n.branch_side(), Some(&servers(&[1, 2, 3, 4])));
        for e in &post {
            assert_eq!(n.insert(e.clone()), InsertOutcome::Applied, "node {own}");
        }
        assert_eq!(n.state(), &fold_sorted(&before, &post), "node {own}");
        check(&n);
    }
    // A node outside the checkpoint's side ignores it.
    let mut n5 = node(5);
    insert_all(&mut n5, &pre);
    n5.insert(m.clone());
    assert!(n5.branch.inert.contains(&m.id()));
    assert_eq!(n5.branch_id(), None);
}

#[test]
fn checkpoint_of_a_partitioned_branch_must_cover_its_partition() {
    let sp = Split::table();
    let side_a: Vec<&Event> = sp.pre.iter().chain([&sp.pa]).chain(&sp.a).collect();
    let (blob, m) = checkpoint(&[1, 2], &side_a, 150);
    let mut n2 = node(2);
    insert_all(
        &mut n2,
        &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat(),
    );
    let before = n2.state().clone();
    n2.insert(m.clone());
    n2.provide_blob(blob);
    assert_eq!(n2.branch_id(), Some(m.id()));
    assert_eq!(n2.state(), &before);
    // A checkpoint of the same side taken before the Partition (an older epoch) is inert.
    let old: Vec<&Event> = sp.pre.iter().collect();
    let (old_blob, mut stale) = checkpoint(&[1, 2], &old, 140);
    if let Payload::Merge { sides } = &mut stale.payload {
        sides[0].side = servers(&[1, 2]);
    }
    stale.origin = O2;
    stale.seq = 9;
    stale.stamp = st(O2, 140);
    let mut n1 = node(1);
    insert_all(
        &mut n1,
        &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat(),
    );
    let before = n1.state().clone();
    n1.insert(stale.clone());
    n1.provide_blob(old_blob);
    assert!(n1.branch.inert.contains(&stale.id()));
    assert_eq!(n1.state(), &before);
    check(&n1);
}

/// A checkpoint may grow its branch by servers that joined it by snapshot (they report the branch but are not in
/// its side): their later events place after it. Only a single-side Merge may do that.
#[test]
fn checkpoint_may_grow_the_branch_side() {
    let sp = Split::table();
    let side_a: Vec<&Event> = sp.pre.iter().chain([&sp.pa]).chain(&sp.a).collect();
    let (blob, m) = checkpoint(&[1, 2, 3], &side_a, 150);
    let late = probe(O3, 9, 160);
    for own in [1, 3] {
        let mut n = node(own);
        insert_all(
            &mut n,
            &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat(),
        );
        // Before the checkpoint node 3 is outside the side: its own event is foreign even here.
        assert_eq!(n.insert(m.clone()), InsertOutcome::Held);
        n.provide_blob(blob.clone());
        assert_eq!(n.branch_side(), Some(&servers(&[1, 2, 3])), "node {own}");
        assert_eq!(n.insert(late.clone()), InsertOutcome::Applied, "node {own}");
        check(&n);
    }
    // Two sides that together grow the branch: not this branch, inert.
    let (blob3, r3) = side_ref(3, &[3], &[]);
    let (blob12, mut r12) = side_ref(1, &[1, 2], &side_a);
    r12.side = servers(&[1, 2, 4]);
    let two = merge_event(O1, 9, 150, vec![r12, r3]);
    let mut n1 = node(1);
    insert_all(
        &mut n1,
        &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat(),
    );
    n1.insert(two.clone());
    n1.provide_blob(blob12);
    n1.provide_blob(blob3);
    assert!(n1.branch.inert.contains(&two.id()));
}

/// The growth checkpoint grows the applied state's side with the Log's branch side, so a later Partition that cuts
/// off a server of the old side applies (live incident: the tap rejoined by snapshot and was taken in;
/// when leaf1 died, the hubs' Partition without it was effective in the Log but apply ignored it, because
/// `state.side` still lacked the tap and the new side was no subset of it: leaf1's Hydra session never moved).
#[test]
fn a_growth_checkpoint_grows_the_state_side_so_a_later_partition_applies() {
    let sp = Split::table();
    let side_a: Vec<&Event> = sp.pre.iter().chain([&sp.pa]).chain(&sp.a).collect();
    let (blob, m) = checkpoint(&[1, 2, 3], &side_a, 150);
    let mut n = node(1);
    insert_all(
        &mut n,
        &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat(),
    );
    assert_eq!(n.state().side, Some(servers(&[1, 2])));
    n.insert(m.clone());
    n.provide_blob(blob);
    assert_eq!(n.branch_side(), Some(&servers(&[1, 2, 3])));
    assert_eq!(n.state().side, Some(servers(&[1, 2, 3])), "taken in");
    // Server 2 dies: the leader partitions to {1, 3}.
    let gone = sid(2);
    assert!(n.state().users.contains_key(&gone));
    let cut: Vec<(OriginId, u64)> = n.held_seq_vector().into_iter().collect();
    let p = partition(O1, m.seq + 1, 170, &[1, 3], &cut);
    assert_eq!(n.insert(p.clone()), InsertOutcome::Applied);
    assert_eq!(n.branch_id(), Some(p.id()), "effective in the Log");
    assert_eq!(n.state().side, Some(servers(&[1, 3])), "and applied");
    assert!(
        n.state().soft_split.contains_key(&ServerId(2)),
        "server 2 soft"
    );
    let netsplit = ev(
        O1,
        p.seq + 1,
        171,
        Payload::Netsplit {
            servers: servers(&[2]),
        },
    );
    assert_eq!(n.insert(netsplit), InsertOutcome::Applied);
    assert!(!n.state().users.contains_key(&gone), "server 2's user went");
    check(&n);
}

/// A node that joined a branch by snapshot from outside its side (it was partitioned away and restarted) follows
/// that branch's checkpoints, so it keeps reporting the branch its leader knows and is taken in by the next one.
#[test]
fn a_node_outside_its_snapshot_branch_follows_its_checkpoints() {
    let sp = Split::table();
    let side_a: Vec<&Event> = sp.pre.iter().chain([&sp.pa]).chain(&sp.a).collect();
    let mut n1 = node(1);
    insert_all(
        &mut n1,
        &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat(),
    );
    n1.compact(st(O2, 115), true);
    let mut n3 = Log::from_snapshot(
        n1.base_state().clone(),
        n1.base_frontier(),
        n1.base_seq().clone(),
        n1.base_fences(),
        n1.snapshot_events(),
    )
    .and_then(|l| l.with_own_server(ServerId(3)))
    .expect("snapshot loads");
    assert_eq!(
        n3.branch_side(),
        Some(&servers(&[1, 2])),
        "outside its own branch"
    );
    let before = n3.state().clone();
    let (blob, m) = checkpoint(&[1, 2], &side_a, 150);
    n3.insert(m.clone());
    n3.provide_blob(blob.clone());
    assert_eq!(n3.branch_id(), Some(m.id()));
    assert_eq!(n3.state(), &before);
    // Its own events stay foreign until a checkpoint takes it in.
    assert_eq!(n3.insert(probe(O3, 3, 160)), InsertOutcome::Foreign);
    // The leader's next checkpoint (its state is still the blob's) takes node 3 in.
    let mut grown: Vec<&Event> = side_a.clone();
    grown.push(&m);
    let r = SideRef {
        side: servers(&[1, 2, 3]),
        cut: cut_of(&grown),
        max_stamp: m.stamp,
        hash: blob.hash(),
    };
    let m2 = merge_event(O1, m.seq + 1, 170, vec![r]);
    n3.insert(m2.clone());
    assert_eq!(n3.branch_side(), Some(&servers(&[1, 2, 3])));
    assert!(n3.is_applied(O3, 3), "placed after the growth checkpoint");
    check(&n3);
}

/// The snapshot of `a_node_outside_its_snapshot_branch_follows_its_checkpoints`: node 3 joined side A's branch
/// ({1, 2}) by snapshot, from outside its side.
fn outsider_of_side_a(sp: &Split) -> Log {
    let mut n1 = node(1);
    insert_all(
        &mut n1,
        &[&sp.pre[..], std::slice::from_ref(&sp.pa), &sp.a[..]].concat(),
    );
    n1.compact(st(O2, 115), true);
    Log::from_snapshot(
        n1.base_state().clone(),
        n1.base_frontier(),
        n1.base_seq().clone(),
        n1.base_fences(),
        n1.snapshot_events(),
    )
    .and_then(|l| l.with_own_server(ServerId(3)))
    .expect("snapshot loads")
}

/// A node outside its branch's side follows a heal of its branch too (a Merge of two or more sides naming it), not
/// only checkpoints: the leader checkpoints only while no other branch is reachable, so a heal can come first, and a
/// node left behind on the healed branch had no side to offer and was never merged again. Its
/// own events stay foreign (its server is in no side) until a growth checkpoint takes it in. A Merge that does not
/// name its branch stays inert.
#[test]
fn a_node_outside_its_branch_follows_a_heal_of_it() {
    let sp = Split::table();
    let side_a: Vec<&Event> = sp.pre.iter().chain([&sp.pa]).chain(&sp.a).collect();
    let mut n3 = outsider_of_side_a(&sp);
    let before = n3.state().clone();
    let (blob_a, ref_a) = side_ref(1, &[1, 2], &side_a);
    let (blob_4, ref_4) = side_ref(4, &[4], &[]);
    let two = merge_event(O1, 9, 150, vec![ref_a, ref_4]);
    n3.insert(two.clone());
    n3.provide_blob(blob_a.clone());
    n3.provide_blob(blob_4.clone());
    assert_eq!(n3.branch_id(), Some(two.id()));
    assert_eq!(n3.branch_side(), Some(&servers(&[1, 2, 4])));
    assert_eq!(
        n3.state(),
        &merge_sides(&[blob_a, blob_4.clone()]).state,
        "the merged state"
    );
    assert_ne!(n3.state(), &before);
    assert_eq!(n3.insert(probe(O3, 3, 160)), InsertOutcome::Foreign);
    check(&n3);

    // Side refs that do not name its branch ({1, 2}): inert.
    let mut other = outsider_of_side_a(&sp);
    let (blob_1, ref_1) = side_ref(1, &[1], &side_a);
    let (_, ref_4) = side_ref(4, &[4], &[]);
    let rival = merge_event(O1, 9, 150, vec![ref_1, ref_4]);
    other.insert(rival.clone());
    other.provide_blob(blob_1);
    other.provide_blob(blob_4);
    assert!(other.branch.inert.contains(&rival.id()));
    assert_eq!(other.state(), &before);
    check(&other);
}

/// The fences of a server a growth checkpoint takes in after a Merge of two or more sides that left it out are
/// placed after both, so they belong to the segment that Merge starts (`SegStart::joined`). Before, the segment rule
/// looked only at the Merge's own servers and put them before it: folding the checkpoint (which ends the earlier
/// segments) then changed the resolution (`compaction changed the fence resolution`: the
/// restarted node's own Excludes of its old incarnations, made once it was taken in).
#[test]
fn fences_of_a_server_taken_in_after_a_heal_are_in_the_heals_segment() {
    let sp = Split::table();
    let side_a: Vec<&Event> = sp.pre.iter().chain([&sp.pa]).chain(&sp.a).collect();
    let mut n3 = outsider_of_side_a(&sp);
    let (blob_a, ref_a) = side_ref(1, &[1, 2], &side_a);
    let (blob_4, ref_4) = side_ref(4, &[4], &[]);
    let two = merge_event(O1, 9, 150, vec![ref_a, ref_4]);
    n3.insert(two.clone());
    n3.provide_blob(blob_a);
    n3.provide_blob(blob_4);
    assert_eq!(n3.branch_id(), Some(two.id()));
    // The growth checkpoint of the merged branch: the leader's state is the merged one, the side takes 3 in.
    let blob = SideState {
        state: n3.state().clone(),
    };
    let mut covered = side_a.clone();
    covered.push(&two);
    let grow = merge_event(
        O1,
        10,
        170,
        vec![SideRef {
            side: servers(&[1, 2, 3, 4]),
            cut: cut_of(&covered),
            max_stamp: two.stamp,
            hash: blob.hash(),
        }],
    );
    n3.insert(grow.clone());
    n3.provide_blob(blob);
    assert_eq!(n3.branch_id(), Some(grow.id()));
    // Its own Exclude, placed after the growth checkpoint.
    let x = exclude(O3, 3, 180, O2, 2, 3, 1);
    assert_eq!(n3.insert(x.clone()), InsertOutcome::Applied);
    assert!(n3.state().excluded.contains_key(&O2));
    let before = n3.state().clone();
    // Folding both Merges and the Exclude: the resolution stays (`reresolve` asserts it in debug builds).
    n3.compact(st(O3, 190), true);
    assert_eq!(n3.counters.resolution_drift, 0);
    assert_eq!(n3.state(), &before);
    assert!(n3.state().excluded.contains_key(&O2));
    check(&n3);
}

#[test]
fn folding_a_checkpoint_prunes_the_archive_below_its_cut() {
    let pre = unsplit();
    let refs: Vec<&Event> = pre.iter().collect();
    let (blob, m) = checkpoint(&[1, 2, 3, 4], &refs, 100);
    let post = [probe(O2, 2, 150), probe(O4, 2, 160), probe(O3, 3, 170)];
    let mut n = node(2);
    insert_all(&mut n, &pre);
    // Folded before the checkpoint: archived, the history is complete.
    n.compact(st(O3, 21), true);
    assert_eq!(n.archive_len(), 6);
    assert_eq!(n.horizon(), BTreeMap::new());
    n.insert(m.clone());
    n.provide_blob(blob);
    insert_all(&mut n, &post);
    let hash = n.hash();
    n.compact(st(O2, 150), true);
    assert_eq!(n.hash(), hash);
    // Everything the checkpoint covers left the archive; the checkpoint itself and what came after it stay.
    assert_eq!(n.archive_len(), 2, "{:?}", n.archive.keys());
    assert!(n.get(O1, 3).is_some(), "the checkpoint");
    assert!(n.get(O2, 2).is_some());
    assert!(n.get(O1, 1).is_none() && n.get(O3, 2).is_none());
    // Covered by the checkpoint: not pruned (nobody needs them), but no longer replayable.
    assert_eq!(n.pruned(), BTreeMap::new());
    assert_eq!(
        n.horizon(),
        BTreeMap::from([(O1, 2), (O2, 1), (O3, 2), (O4, 1)])
    );
    assert!(n.blobs.is_empty() && n.referenced_blob_hashes().is_empty());
    assert_eq!(n.uncompacted_len(), 2);
    check(&n);
}

/// A `SideRef` of `ids` at `cut`, without a side state.
fn bare_side(ids: &[u32], cut: &[(OriginId, u64)]) -> SideRef {
    SideRef {
        side: servers(ids),
        cut: cut.iter().copied().collect(),
        max_stamp: Stamp::ZERO,
        hash: [0; 32],
    }
}

/// Server 2's branch {2, 4} comes from the heal `m0`; servers 1 and 3 healed with each other in `left` (foreign
/// here), then rejoined branch {2, 4}. `Log::checkpoint_rivals` names `left`, which beats a growth checkpoint whose
/// cut does not cover it; with the cut raised to cover it the checkpoint descends from it and applies.
#[test]
fn a_checkpoint_that_covers_a_left_merge_is_not_beaten_by_it() {
    let p = partition(O2, 1, 50, &[2], &[]);
    let m0 = merge_event(
        O2,
        2,
        100,
        vec![bare_side(&[2], &[(O2, 1)]), bare_side(&[4], &[])],
    );
    let left = merge_event(O1, 1, 150, vec![bare_side(&[1], &[]), bare_side(&[3], &[])]);
    let mut n = node(2);
    for e in [&p, &m0, &left] {
        n.insert(e.clone());
    }
    assert_eq!(n.branch_side(), Some(&servers(&[2, 4])));
    let applied: BTreeMap<OriginId, u64> = [(O2, 2)].into_iter().collect();
    assert_eq!(
        n.checkpoint_rivals(&applied),
        vec![(left.id(), servers(&[1, 3]))]
    );
    let mut covered = applied.clone();
    covered.insert(O1, 1);
    assert!(n.checkpoint_rivals(&covered).is_empty());

    // Uncovered, the growth checkpoint loses; covered, it applies and takes servers 1 and 3 in.
    for (cut, side) in [
        (&applied, servers(&[2, 4])),
        (&covered, servers(&[1, 2, 3, 4])),
    ] {
        let mut n2 = n.clone();
        let cut: Vec<(OriginId, u64)> = cut.iter().map(|(o, c)| (*o, *c)).collect();
        let grow = merge_event(O2, 3, 200, vec![bare_side(&[1, 2, 3, 4], &cut)]);
        n2.insert(grow);
        assert_eq!(n2.branch_side(), Some(&side));
    }
}

// ---- Properties ----

/// A generated event of a side: (origin index within the side, nick index or none for a probe).
type Gen = (usize, Option<usize>);

/// A generated post-cut event: (origin index, stamp offset, nick index or none for a probe).
type PostGen = (usize, u64, Option<usize>);

const POOL: [&str; 3] = ["x", "y", "z"];

fn build(a: &[Gen], b: &[Gen], post: &[PostGen]) -> Split {
    let side_events = |gens: &[Gen], origins: [OriginId; 2], next: [u64; 2], base: u64| {
        let mut next = next;
        gens.iter()
            .enumerate()
            .map(|(i, (oi, n))| {
                let o = origins[*oi % 2];
                let seq = next[*oi % 2];
                next[*oi % 2] += 1;
                let at = base + 2 * i as u64;
                match n {
                    Some(n) => nick(o, seq, at, u128::from(o.server.0), POOL[*n]),
                    None => probe(o, seq, at),
                }
            })
            .collect::<Vec<_>>()
    };
    let a = side_events(a, [O1, O2], [4, 3], 110);
    let b = side_events(b, [O3, O4], [4, 3], 111);
    let post = post.to_vec();
    Split::new(a.clone(), b.clone(), move |m_seq| {
        let mut next: BTreeMap<OriginId, (u64, u64)> = BTreeMap::new();
        for e in a.iter().chain(&b) {
            next.insert(e.origin, (e.seq + 1, e.stamp.wall_ms));
        }
        next.entry(O1).or_insert((4, 0)).0 = m_seq + 1;
        next.get_mut(&O1).expect("O1").1 = M_AT;
        next.entry(O2).or_insert((3, 0));
        next.entry(O3).or_insert((4, 0));
        next.entry(O4).or_insert((3, 0));
        let mut out = Vec::new();
        for (oi, dt, n) in post {
            let o = [O1, O2, O3, O4][oi % 4];
            let (seq, last) = next.get_mut(&o).expect("origin");
            let at = (*last).max(150 + dt).max(*last + 1);
            *last = at;
            let e = match n {
                Some(n) => nick(o, *seq, at, u128::from(o.server.0), POOL[n]),
                None => probe(o, *seq, at),
            };
            *seq += 1;
            out.push(e);
        }
        out
    })
}

fn arb_split() -> impl Strategy<Value = Split> {
    let side = (0usize..2, proptest::option::of(0usize..3));
    (
        proptest::collection::vec(side.clone(), 0..5),
        proptest::collection::vec(side, 0..5),
        proptest::collection::vec(
            (0usize..4, 0u64..100, proptest::option::of(0usize..3)),
            0..6,
        ),
    )
        .prop_map(|(a, b, post): (Vec<Gen>, Vec<Gen>, Vec<PostGen>)| build(&a, &b, &post))
}

impl std::fmt::Debug for Split {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Compact: `index:origin#seq@wall kind`.
        let events: Vec<String> = self
            .all()
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let kind = match &e.payload {
                    Payload::NickChange { nick, .. } => format!("nick {nick}"),
                    Payload::Partition { .. } => "partition".into(),
                    Payload::Merge { .. } => "merge".into(),
                    Payload::UserConnect { nick, .. } => format!("connect {nick}"),
                    _ => "probe".into(),
                };
                format!(
                    "{i}:{}#{}@{} {kind}",
                    e.origin.server.0, e.seq, e.stamp.wall_ms
                )
            })
            .collect();
        f.debug_list().entries(events).finish()
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Any arrival order (with duplicates, blobs supplied at any point) of a two-branch history and its Merge gives
    /// every node, on either side, the reference state: `merge_sides` of the blobs, then the post-cut events.
    #[test]
    fn merge_converges_for_any_arrival_order(
        (sp, order, dups, blob_at, own) in arb_split().prop_flat_map(|sp| {
            let n = sp.all().len();
            (
                Just(sp),
                Just((0..n).collect::<Vec<usize>>()).prop_shuffle(),
                proptest::collection::vec(0..n, 0..4),
                0..=n,
                1u32..=4,
            )
        })
    ) {
        let all = sp.all();
        let mut log = node(own);
        let arrivals: Vec<usize> = order.iter().copied().chain(dups).collect();
        for (i, at) in arrivals.iter().enumerate() {
            if i == blob_at {
                sp.provide(&mut log);
            }
            log.insert(all[*at].clone());
        }
        sp.provide(&mut log);
        check(&log);
        prop_assert_eq!(log.hash(), sp.expected().hash());
        let res = &log.fences;
        prop_assert!(
            log.aside.values().all(|e| log.branch.place(e, res.place(e)) == Slot::Subsumed),
            "the Merge brings every foreign event home or subsumes it"
        );
    }

    /// The same with compaction at watermarks a node could reach (§6.6): below every event not yet arrived, and,
    /// until the Merge is held, below every post-cut event (the blob producer caps its frontier at
    /// the blob's cut until the Merge is known). Compacting past the Merge is the rebuild at M.
    #[test]
    fn merge_converges_with_compaction(
        (sp, order, compact_at, own) in arb_split().prop_flat_map(|sp| {
            let n = sp.all().len();
            (
                Just(sp),
                Just((0..n).collect::<Vec<usize>>()).prop_shuffle(),
                proptest::collection::vec(any::<bool>(), n),
                1u32..=4,
            )
        })
    ) {
        let all = sp.all();
        let mut log = node(own);
        sp.provide(&mut log);
        let below = |t: Stamp| Stamp {
            wall_ms: t.wall_ms - 1,
            counter: u32::MAX,
            server: ServerId(u32::MAX),
            incarnation: Incarnation(u64::MAX),
        };
        for (i, at) in order.iter().enumerate() {
            let out = log.insert(all[*at].clone());
            prop_assert!(!matches!(out, InsertOutcome::BelowBase | InsertOutcome::BaseConflict { .. }), "{out:?}");
            sp.provide(&mut log);
            if compact_at[i] {
                let pending = order[i + 1..].iter().map(|j| all[*j].stamp);
                let known = |e: &Event| order[..=i].iter().any(|j| all[*j].id() == e.id());
                let capped = (!known(&sp.m)).then(|| sp.post.iter().map(|e| e.stamp)).into_iter().flatten();
                // Until this side's Partition is held, its emitter (a counted member) never holds the far side's
                // events after the cut, so W stays below them.
                let (own_p, far_p, far) = if own <= 2 { (&sp.pa, &sp.pb, &sp.b) } else { (&sp.pb, &sp.pa, &sp.a) };
                let far_post = sp.post.iter().filter(|e| (e.origin.server.0 <= 2) != (own <= 2));
                let unsplit = (!known(own_p))
                    .then(|| [far_p].into_iter().chain(far).chain(far_post).map(|e| e.stamp))
                    .into_iter()
                    .flatten();
                let w = pending
                    .chain(capped)
                    .chain(unsplit)
                    .min()
                    .map_or(Stamp { wall_ms: 10_000, ..Stamp::ZERO }, below);
                log.compact(w, false);
                check(&log);
            }
        }
        check(&log);
        prop_assert_eq!(log.counters().resolution_drift, 0);
        prop_assert_eq!(log.hash(), sp.expected().hash());
    }

    /// A concurrent rival Merge (by a fifth origin, with B's side state taken right at its Partition) stamped before
    /// or after M: the lower one wins on every node whatever the arrival order. If the rival wins, B's later events
    /// are its post-cut events and follow it by own stamp.
    #[test]
    fn concurrent_merge_lowest_wins_for_any_arrival_order(
        (sp, rival_at, order, own) in arb_split().prop_flat_map(|sp| {
            let n = sp.all().len() + 1;
            (
                Just(sp),
                (M_AT - 30)..(M_AT + 30),
                Just((0..n).collect::<Vec<usize>>()).prop_shuffle(),
                1u32..=4,
            )
        })
    ) {
        let rival_at = if rival_at == M_AT { M_AT + 1 } else { rival_at };
        let early_b: Vec<&Event> = sp.pre.iter().chain([&sp.pb]).collect();
        let (blob_b0, ref_b0) = side_ref(3, &[3, 4], &early_b);
        let Payload::Merge { sides } = &sp.m.payload else { unreachable!() };
        let rival = merge_event(origin(5), 1, rival_at, vec![sides[0].clone(), ref_b0]);
        let all: Vec<Event> = sp.all().into_iter().chain([rival]).collect();
        let mut log = node(own);
        for at in &order {
            log.insert(all[*at].clone());
            sp.provide(&mut log);
            log.provide_blob(blob_b0.clone());
        }
        check(&log);
        let expected = if rival_at < M_AT {
            let merged = merge_sides(&[sp.blobs[0].clone(), blob_b0]).state;
            let later: Vec<Event> = sp.b.iter().chain(&sp.post).cloned().collect();
            fold_sorted(&merged, &later)
        } else {
            sp.expected()
        };
        prop_assert_eq!(log.hash(), expected.hash());
    }

    /// An indefinitely long split: however many far-side events arrive, the foreign hold stays within its bound,
    /// and the held set does not depend on arrival order.
    #[test]
    fn foreign_hold_never_grows_past_its_bound(
        n in 0usize..200,
        cap in 1usize..16,
        order in Just((0..200usize).collect::<Vec<_>>()).prop_shuffle(),
    ) {
        let far: Vec<Event> = (1..=200u64).flat_map(|s| [probe(O3, s, 1000 + 2 * s), probe(O4, s, 1001 + 2 * s)]).collect();
        let pa = partition(O1, 1, 100, &[1, 2], &[]);
        let mut forward = node(1);
        forward.set_aside_cap(cap);
        forward.insert(pa.clone());
        let mut shuffled = node(1);
        shuffled.set_aside_cap(cap);
        for e in &far[..n] {
            forward.insert(e.clone());
            prop_assert!(forward.aside_len() as usize <= cap);
        }
        for i in order.iter().filter(|i| **i < n) {
            shuffled.insert(far[*i].clone());
            prop_assert!(shuffled.aside_len() as usize <= cap);
        }
        shuffled.insert(pa);
        prop_assert_eq!(&forward.aside, &shuffled.aside);
        prop_assert_eq!(forward.state(), shuffled.state());
    }
}

// ---- Restarts in a split ----

/// A state whose branch side is `side` (a base that folded a Partition to it).
fn based(side: &[u32]) -> State {
    let mut s = State::new();
    s.side = Some(servers(side));
    s
}

/// A log on a base of side {1,3,4} with `folded` as its folded branch fence and `held` events, for `own` (and
/// `provider`).
fn on_base(folded: &Event, held: Vec<Event>, own: u32, provider: Option<u32>) -> Log {
    Log::from_snapshot_for(
        rules::SUPPORTED_MAX_RULES,
        based(&[1, 3, 4]),
        folded.stamp,
        BTreeMap::from([(O1, folded.seq)]),
        vec![folded.clone()],
        held,
        ServerId(own),
        provider.map(ServerId),
    )
    .expect("loads")
}

/// Server 2 restarted onto a branch whose side left it out ({1,3,4}); the branch then split again ({4} alone). The
/// outsider follows the branch's first Partition (it reports a live branch, whose heal can name it).
#[test]
fn an_outsider_follows_its_branchs_partition() {
    let away = partition(O1, 1, 100, &[1, 3, 4], &[(O1, 0)]);
    let alone = partition(O4, 1, 150, &[4], &[(O1, 1)]);
    let log = on_base(&away, vec![alone.clone()], 2, None);
    assert_eq!(log.branch_side(), Some(&servers(&[4])));
    assert_eq!(log.branch_id(), Some(alone.id()));
}

/// Server 1 restarted and joined by the snapshot of server 3, whose branch partitioned server 1's old incarnation
/// away ({3,4}). Judged for server 1 the Partition would be inert (it leaves server 1 out), and the loaded state not
/// the provider's (`snapshot_mismatches`); the snapshot's fences are judged as its provider judged them.
#[test]
fn a_snapshot_follows_its_providers_branch() {
    let base = partition(O1, 1, 100, &[1, 3, 4], &[(O1, 0)]);
    let split = partition(O3, 1, 150, &[3, 4], &[(O1, 1)]);
    let provider = on_base(&base, vec![split.clone()], 3, None);
    assert_eq!(provider.branch_side(), Some(&servers(&[3, 4])));
    let joiner = on_base(&base, vec![split.clone()], 1, Some(3));
    assert_eq!(joiner.branch_side(), Some(&servers(&[3, 4])));
    assert_eq!(joiner.hash(), provider.hash());
    // Without the provider it follows the old incarnation's branch.
    let own = on_base(&base, vec![split], 1, None);
    assert_eq!(own.branch_side(), Some(&servers(&[1, 3, 4])));
}

/// A log loaded from a provider's snapshot judges the held fences that snapshot carried as the provider did, and
/// says so until they are folded; fences that arrive later, and folded ones, are judged for its own server.
#[test]
fn a_snapshot_joined_log_judges_held_fences_for_its_provider() {
    let base = partition(O1, 1, 100, &[1, 3, 4], &[(O1, 0)]);
    let split = partition(O3, 1, 150, &[3, 4], &[(O1, 1)]);
    assert!(!on_base(&base, vec![split.clone()], 3, None).judges_for_provider());
    assert!(!on_base(&base, vec![split.clone()], 1, Some(1)).judges_for_provider());
    assert!(!on_base(&base, vec![], 1, Some(3)).judges_for_provider());
    assert!(on_base(&base, vec![split.clone()], 1, Some(3)).judges_for_provider());

    // A fence beyond the snapshot is the joiner's own judgement.
    let mut joiner = on_base(&base, vec![], 1, Some(3));
    joiner.insert(split);
    assert!(!joiner.judges_for_provider());
}

/// Server 2's new incarnation (`O2` is its dead one).
const O2_NEW: OriginId = OriginId {
    server: ServerId(2),
    incarnation: Incarnation(2),
};

/// The heal of {1,3} with the restarted server 2 alone: its cut names `O2_NEW`, nothing of the dead `O2`.
fn heal_of_restarted(seq: u64) -> Event {
    let side = |s: &[u32], cut: &[(OriginId, u64)], tag: u8| SideRef {
        side: servers(s),
        cut: cut.iter().copied().collect(),
        max_stamp: st(O1, 250),
        hash: [tag; 32],
    };
    merge_event(
        O1,
        seq,
        300,
        vec![
            side(&[1, 3], &[(O1, seq - 1), (O3, 2)], 1),
            side(&[2], &[(O1, 1), (O2_NEW, 2), (O3, 2)], 2),
        ],
    )
}

/// A dead incarnation's event the merged sides never held (it ran on a third branch, whose server 4 relayed it at the
/// next heal) comes after every node folded the heal of {1,3} and the restarted server 2. Placed after the Merge it
/// would be below the base frontier (`BelowBase`; history pruned: adoption). It is foreign after a Merge whose cut
/// names a newer incarnation of its server, held or folded.
#[test]
fn a_dead_incarnations_event_beyond_a_merge_is_foreign() {
    let m = heal_of_restarted(2);
    let dead = probe(O2, 1, 120);
    let folded = || {
        let mut base = State::new();
        base.side = Some(servers(&[1, 2, 3]));
        Log::from_snapshot_for(
            rules::SUPPORTED_MAX_RULES,
            base,
            st(O1, 350),
            BTreeMap::from([(O1, 2), (O2_NEW, 2), (O3, 2)]),
            vec![m.clone()],
            Vec::new(),
            ServerId(3),
            None,
        )
        .expect("loads")
    };
    let mut log = folded();
    assert_eq!(log.foreign_above(O2), Some(0));
    assert_eq!(log.foreign_above(O2_NEW), None);
    assert_eq!(log.insert(dead.clone()), InsertOutcome::Foreign);

    // Held (not yet folded) it is foreign alike: no node applies it before the fold.
    let pa = partition(O1, 1, 100, &[1, 3], &[(O1, 0)]);
    let mut log = on_base(&pa, vec![m.clone()], 3, None);
    assert_eq!(log.branch_id(), Some(m.id()));
    assert_eq!(log.insert(dead), InsertOutcome::Foreign);
}

/// Server 3, never partitioned, takes O4's Partition to {3 4} as its branch, though that
/// Partition's cut covers O1's events up to 5 (emitted on a branch O1 had established), which server 3 does not hold.
/// Its own cut covers every effective fence (`uncovered_fences` is empty), but not what that fence's cut covers:
/// `unheld_partition_cuts` names it until server 3 holds O1's events up to 5.
#[test]
fn a_partition_whose_cut_covers_events_not_held_is_named() {
    let mut n = node(3);
    n.insert(partition(O4, 1, 100, &[3, 4], &[(O1, 5)]));
    assert_eq!(n.branch_side(), Some(&servers(&[3, 4])));
    let held = n.held_seq_vector();
    assert!(n.uncovered_fences(&held).is_empty());
    assert_eq!(n.unheld_partition_cuts(), vec![(O1, 5)]);
    for seq in 1..=4 {
        n.insert(ev(O1, seq, 10 * seq, Payload::Probe { value: seq }));
    }
    assert_eq!(n.unheld_partition_cuts(), vec![(O1, 5)]);
    n.insert(ev(O1, 5, 50, Payload::Probe { value: 5 }));
    assert!(n.unheld_partition_cuts().is_empty());
}

/// The same server 3 partitions on: its cut keeps O1's events up to 5 in its new branch's past although it holds
/// none of them, so a branch fence among them that arrives later is not left out by its own Partition.
#[test]
fn a_partition_cut_keeps_what_the_branchs_partitions_cover() {
    let mut n = node(3);
    n.insert(partition(O4, 1, 100, &[3, 4], &[(O1, 5)]));
    let cut = n.partition_cut();
    assert_eq!(cut.get(&O1), Some(&5));
    assert_eq!(cut.get(&O4), Some(&1));
    for seq in 1..=7 {
        n.insert(ev(O1, seq, 10 * seq, Payload::Probe { value: seq }));
    }
    assert_eq!(n.partition_cut(), n.held_seq_vector());
}
