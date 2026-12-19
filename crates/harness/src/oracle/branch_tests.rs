//! Branch handling of the oracle on synthetic histories (no network): 2-way, 3-way and
//! nested splits, a Merge inside a side state, a checkpoint, a restart during a split, and side
//! states that do not match the audit.
//!
//! Each reference state is built without a `Log`: side states fold their branch's events in key
//! order with `apply`, a Merge is `merge_sides_at` of those, and post-cut events follow by their
//! own stamps (split-semantics.md §4 "Log").

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, Payload, SideRef};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::log::Log;
use ircu3_core::merge::{SideState, merge_sides_at};
use ircu3_core::state::State;

use super::Oracle;

fn origin(server: u32, incarnation: u64) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(incarnation),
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
        stamp: Stamp {
            wall_ms,
            counter: 0,
            server: o.server,
            incarnation: o.incarnation,
        },
        session,
        payload,
    }
}

fn sid(n: u128) -> SessionId {
    SessionId(0x0123_4567_89ab_cdef_0000_0000_0000_0000 | (n << 64) | n)
}

/// A probe opening `o`'s stream.
fn opener(o: OriginId, seq: u64, wall_ms: u64) -> Event {
    ev(o, seq, wall_ms, Payload::Probe { value: 0 })
}

fn connect(o: OriginId, seq: u64, wall_ms: u64, session: u128, nick: &str, host: &str) -> Event {
    ev(
        o,
        seq,
        wall_ms,
        Payload::UserConnect {
            session: sid(session),
            nick: nick.into(),
            ident: "id".into(),
            host: host.into(),
        },
    )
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

fn probe(o: OriginId, seq: u64, wall_ms: u64) -> Event {
    ev(o, seq, wall_ms, Payload::Probe { value: seq })
}

fn servers(ids: &[u32]) -> BTreeSet<ServerId> {
    ids.iter().map(|i| ServerId(*i)).collect()
}

/// A Partition whose cut also covers its emitter's own earlier events (`held_seq_vector` always does), unless `cut`
/// names the emitter itself.
fn partition(o: OriginId, seq: u64, wall_ms: u64, side: &[u32], cut: &[(OriginId, u64)]) -> Event {
    let mut cut: BTreeMap<OriginId, u64> = cut.iter().copied().collect();
    if seq > 1 {
        cut.entry(o).or_insert(seq - 1);
    }
    ev(
        o,
        seq,
        wall_ms,
        Payload::Partition {
            side: servers(side),
            cut,
        },
    )
}

fn merge(o: OriginId, seq: u64, wall_ms: u64, sides: Vec<SideRef>) -> Event {
    ev(o, seq, wall_ms, Payload::Merge { sides })
}

/// `events` folded onto `base` in key order with plain `apply` (no Merge among them).
fn fold(base: &State, events: &[&Event]) -> State {
    let mut sorted = events.to_vec();
    sorted.sort_by_key(|e| e.order_key());
    let mut s = base.clone();
    for e in sorted {
        assert!(
            !matches!(e.payload, Payload::Merge { .. }),
            "fold takes no Merge"
        );
        apply(&mut s, e);
    }
    s
}

/// `events` after a Merge: placed by their own stamps.
fn after_merge(base: State, events: &[&Event]) -> State {
    let mut sorted = events.to_vec();
    sorted.sort_by_key(|e| e.stamp);
    let mut s = base;
    for e in sorted {
        apply(&mut s, e);
    }
    s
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

/// A side's blob (its state) and the `SideRef` naming it, cut = the side's events.
fn side_ref(side: &[u32], state: State, events: &[&Event]) -> (SideState, SideRef) {
    let blob = SideState { state };
    let r = SideRef {
        side: servers(side),
        cut: cut_of(events),
        max_stamp: events.iter().map(|e| e.stamp).max().unwrap_or(Stamp::ZERO),
        hash: blob.hash(),
    };
    (blob, r)
}

fn merged(blobs: &[SideState], m: &Event) -> State {
    merge_sides_at(blobs, Some(m.stamp)).state
}

fn oracle(events: &[&Event]) -> Oracle {
    Oracle::from_audit(events.iter().map(|e| (*e).clone()).collect())
}

fn expected_on(oracle: &Oracle, events: &[&Event], own: u32) -> State {
    oracle
        .expected_state(None, &cut_of(events), ServerId(own))
        .unwrap_or_else(|e| panic!("expected state on server {own}: {e:#}"))
}

/// A one-total-order oracle: every event in one total order (`Log` following no branch).
fn total_order(events: &[&Event]) -> State {
    Log::from_snapshot(
        State::genesis(None),
        Stamp::ZERO,
        BTreeMap::new(),
        Vec::new(),
        events.iter().map(|e| (*e).clone()).collect(),
    )
    .expect("loads")
    .state()
    .clone()
}

/// Sides {1,2} | {3,4} with a nick collision between them and post-cut events on both.
struct TwoWay {
    pre: Vec<Event>,
    pa: Event,
    pb: Event,
    a: Vec<Event>,
    b: Vec<Event>,
    blobs: Vec<SideState>,
    refs: Vec<SideRef>,
    m: Event,
    post: Vec<Event>,
}

impl TwoWay {
    fn new() -> TwoWay {
        let pre = vec![
            opener(O1, 1, 5),
            connect(O1, 2, 10, 1, "alice", "a"),
            connect(O3, 1, 12, 3, "bob", "b"),
            probe(O2, 1, 13),
            probe(O4, 1, 14),
        ];
        let pa = partition(O1, 3, 100, &[1, 2], &[(O3, 1), (O4, 1)]);
        let pb = partition(O3, 2, 101, &[3, 4], &[(O1, 2), (O2, 1)]);
        // Both sides claim "carol" in the same second (IRCu's nick TS): the Merge kills both (`m_nick.c` 476-495).
        let a = vec![connect(O1, 4, 110, 11, "carol", "a2"), probe(O2, 2, 111)];
        let b = vec![
            connect(O3, 3, 120, 33, "carol", "b2"),
            nick(O3, 4, 121, 3, "dave"),
            probe(O4, 2, 122),
        ];
        let side_a: Vec<&Event> = pre.iter().chain([&pa]).chain(&a).collect();
        let side_b: Vec<&Event> = pre.iter().chain([&pb]).chain(&b).collect();
        let genesis = State::genesis(None);
        let (blob_a, ref_a) = side_ref(&[1, 2], fold(&genesis, &side_a), &side_a);
        let (blob_b, ref_b) = side_ref(&[3, 4], fold(&genesis, &side_b), &side_b);
        let m = merge(O1, 5, 200, vec![ref_a.clone(), ref_b.clone()]);
        let post = vec![
            // Created on B before it learnt of the Merge: still placed after it.
            connect(O3, 5, 150, 34, "erin", "b3"),
            nick(O1, 6, 210, 1, "frank"),
        ];
        TwoWay {
            pre,
            pa,
            pb,
            a,
            b,
            blobs: vec![blob_a, blob_b],
            refs: vec![ref_a, ref_b],
            m,
            post,
        }
    }

    fn all(&self) -> Vec<&Event> {
        self.pre
            .iter()
            .chain([&self.pa, &self.pb])
            .chain(&self.a)
            .chain(&self.b)
            .chain([&self.m])
            .chain(&self.post)
            .collect()
    }

    fn reference(&self) -> State {
        let post: Vec<&Event> = self.post.iter().collect();
        after_merge(merged(&self.blobs, &self.m), &post)
    }
}

#[test]
fn two_way_merge_comes_from_the_side_states() {
    let t = TwoWay::new();
    let all = t.all();
    let reference = t.reference();
    assert!(
        !reference.nicks.contains_key("carol") && reference.nicks.contains_key("erin"),
        "{:?}",
        reference.nicks
    );
    let o = oracle(&all);
    for own in 1..=4 {
        assert_eq!(expected_on(&o, &all, own), reference, "server {own}");
    }
    // The one-total-order fold gets a heal wrong.
    assert_ne!(total_order(&all), reference);
}

#[test]
fn before_the_merge_each_side_sees_only_its_branch() {
    let t = TwoWay::new();
    let pre_merge: Vec<&Event> = t
        .pre
        .iter()
        .chain([&t.pa, &t.pb])
        .chain(&t.a)
        .chain(&t.b)
        .collect();
    let o = oracle(&pre_merge);
    assert_eq!(expected_on(&o, &pre_merge, 2), t.blobs[0].state);
    assert_eq!(expected_on(&o, &pre_merge, 4), t.blobs[1].state);
    assert_ne!(t.blobs[0].state, t.blobs[1].state);
}

#[test]
fn a_side_state_that_is_not_the_fold_of_its_cut_is_a_failure() {
    let mut t = TwoWay::new();
    // B's producer offered a state with a user no audited event created.
    let side_b: Vec<&Event> = t.pre.iter().chain([&t.pb]).chain(&t.b).collect();
    let phantom = connect(O4, 3, 123, 44, "ghost", "x");
    let mut with_phantom = side_b.clone();
    with_phantom.push(&phantom);
    let genesis = State::genesis(None);
    let (_, mut bad) = side_ref(&[3, 4], fold(&genesis, &with_phantom), &side_b);
    bad.cut = t.refs[1].cut.clone();
    t.m = merge(O1, 5, 200, vec![t.refs[0].clone(), bad]);
    let all = t.all();
    let o = oracle(&all);
    let err = o
        .expected_state(None, &cut_of(&all), ServerId(1))
        .expect_err("a side state that does not match the audit");
    let text = format!("{err:#}");
    assert!(text.contains("side state"), "{text}");
    assert!(text.contains("ServerId(3)"), "{text}");
}

#[test]
fn three_way_merge() {
    let pre = [
        opener(O1, 1, 5),
        connect(O1, 2, 10, 1, "alice", "a"),
        connect(O2, 1, 11, 2, "bob", "b"),
        connect(O3, 1, 12, 3, "carol", "c"),
    ];
    let p1 = partition(O1, 3, 100, &[1], &[(O2, 1), (O3, 1)]);
    let p2 = partition(O2, 2, 101, &[2], &[(O1, 2), (O3, 1)]);
    let p3 = partition(O3, 2, 102, &[3], &[(O1, 2), (O2, 1)]);
    let a = vec![connect(O1, 4, 110, 11, "dave", "a2")];
    let b = vec![connect(O2, 3, 111, 22, "dave", "b2")];
    let c = vec![
        connect(O3, 3, 112, 33, "dave", "c2"),
        nick(O3, 4, 113, 3, "erin"),
    ];
    let genesis = State::genesis(None);
    let mut blobs = Vec::new();
    let mut refs = Vec::new();
    for (side, p, evs) in [(1, &p1, &a), (2, &p2, &b), (3, &p3, &c)] {
        let events: Vec<&Event> = pre.iter().chain([p]).chain(evs.iter()).collect();
        let (blob, r) = side_ref(&[side], fold(&genesis, &events), &events);
        blobs.push(blob);
        refs.push(r);
    }
    let m = merge(O2, 4, 200, refs);
    let post = [nick(O3, 5, 150, 3, "frank"), probe(O1, 5, 210)];
    let all: Vec<&Event> = pre
        .iter()
        .chain([&p1, &p2, &p3])
        .chain(&a)
        .chain(&b)
        .chain(&c)
        .chain([&m])
        .chain(&post)
        .collect();
    let reference = after_merge(merged(&blobs, &m), &post.iter().collect::<Vec<_>>());
    // The three claims of "dave" are in the same second: the Merge kills all of them.
    assert_eq!(
        reference
            .users
            .values()
            .filter(|u| u.nick == "dave")
            .count(),
        0
    );
    let o = oracle(&all);
    for own in 1..=3 {
        assert_eq!(expected_on(&o, &all, own), reference, "server {own}");
    }
}

/// {1,2,3} | {4}; inside the first, {1,2} | {3}, merged back while {4} is still away; then
/// {1,2,3} and {4} merge, whose first side state contains M1.
#[test]
fn nested_partitions_and_a_merge_inside_a_side_state() {
    let pre = [
        opener(O1, 1, 5),
        connect(O1, 2, 10, 1, "alice", "a"),
        connect(O3, 1, 12, 3, "carol", "c"),
        connect(O4, 1, 13, 4, "dan", "d"),
    ];
    let pa = partition(O1, 3, 100, &[1, 2, 3], &[(O4, 1)]);
    let pb = partition(O4, 2, 101, &[4], &[(O1, 2), (O3, 1)]);
    // Nested, inside {1,2,3}.
    let pa12 = partition(O1, 4, 120, &[1, 2], &[(O3, 1), (O4, 1)]);
    let pa3 = partition(O3, 2, 121, &[3], &[(O1, 3), (O4, 1)]);
    let a12 = vec![connect(O1, 5, 130, 11, "erin", "a2")];
    let a3 = vec![nick(O3, 3, 131, 3, "erin")];
    let b = vec![connect(O4, 3, 140, 44, "frank", "d2")];
    let genesis = State::genesis(None);
    let ev12: Vec<&Event> = pre.iter().chain([&pa, &pa12]).chain(&a12).collect();
    let ev3: Vec<&Event> = pre.iter().chain([&pa, &pa3]).chain(&a3).collect();
    let (blob12, ref12) = side_ref(&[1, 2], fold(&genesis, &ev12), &ev12);
    let (blob3, ref3) = side_ref(&[3], fold(&genesis, &ev3), &ev3);
    let m1 = merge(O1, 6, 150, vec![ref12, ref3]);
    let after_m1 = vec![connect(O3, 4, 160, 34, "gina", "c2"), probe(O1, 7, 161)];
    let side123: Vec<&Event> = ev12
        .iter()
        .copied()
        .chain(ev3.iter().copied())
        .chain([&m1])
        .chain(&after_m1)
        .collect();
    let state123 = after_merge(
        merged(&[blob12, blob3], &m1),
        &after_m1.iter().collect::<Vec<_>>(),
    );
    let (blob123, ref123) = side_ref(&[1, 2, 3], state123, &side123);
    let ev4: Vec<&Event> = pre.iter().chain([&pb]).chain(&b).collect();
    let (blob4, ref4) = side_ref(&[4], fold(&genesis, &ev4), &ev4);
    let m2 = merge(O1, 8, 200, vec![ref123, ref4]);
    let post = [nick(O4, 4, 210, 44, "hank")];
    let all: Vec<&Event> = pre
        .iter()
        .chain([&pa, &pb, &pa12, &pa3])
        .chain(&a12)
        .chain(&a3)
        .chain(&b)
        .chain([&m1])
        .chain(&after_m1)
        .chain([&m2])
        .chain(&post)
        .collect();
    let reference = after_merge(
        merged(&[blob123, blob4], &m2),
        &post.iter().collect::<Vec<_>>(),
    );
    assert!(reference.nicks.contains_key("hank") && reference.nicks.contains_key("gina"));
    let o = oracle(&all);
    for own in 1..=4 {
        assert_eq!(expected_on(&o, &all, own), reference, "server {own}");
    }
}

/// A single-side Merge of a never-partitioned branch changes nothing.
#[test]
fn a_checkpoint_changes_nothing() {
    let before = [
        opener(O1, 1, 5),
        connect(O1, 2, 10, 1, "alice", "a"),
        connect(O2, 1, 11, 2, "bob", "b"),
        nick(O2, 2, 12, 2, "carol"),
    ];
    let refs: Vec<&Event> = before.iter().collect();
    let genesis = State::genesis(None);
    let (blob, r) = side_ref(&[1, 2], fold(&genesis, &refs), &refs);
    let cp = merge(O1, 3, 100, vec![r]);
    let post = [
        nick(O1, 4, 110, 1, "dave"),
        connect(O2, 3, 120, 22, "erin", "b2"),
    ];
    let all: Vec<&Event> = before.iter().chain([&cp]).chain(&post).collect();
    let reference = after_merge(merged(&[blob], &cp), &post.iter().collect::<Vec<_>>());
    let plain: Vec<&Event> = before.iter().chain(&post).collect();
    assert_eq!(reference, fold(&genesis, &plain));
    let o = oracle(&all);
    for own in 1..=2 {
        assert_eq!(expected_on(&o, &all, own), reference, "server {own}");
    }
}

/// Server 4 restarts on side B during the split: its new incarnation's `ServerRestarted` removes
/// its old users there; side A never sees the new incarnation until the Merge.
#[test]
fn a_restart_during_a_split() {
    let o4b = origin(4, 2);
    let pre = [
        opener(O1, 1, 5),
        connect(O1, 2, 10, 1, "alice", "a"),
        connect(O3, 1, 12, 3, "bob", "b"),
        connect(O4, 1, 13, 4, "dan", "d"),
    ];
    let pa = partition(O1, 3, 100, &[1, 2], &[(O3, 1), (O4, 1)]);
    let pb = partition(O3, 2, 101, &[3, 4], &[(O1, 2)]);
    let a = vec![nick(O1, 4, 110, 1, "ann")];
    let b = vec![
        ev(
            o4b,
            1,
            130,
            Payload::ServerRestarted {
                server: ServerId(4),
                old_incarnation: Incarnation(1),
            },
        ),
        connect(o4b, 2, 131, 45, "dan", "d"),
    ];
    let genesis = State::genesis(None);
    let ev_a: Vec<&Event> = pre.iter().chain([&pa]).chain(&a).collect();
    let ev_b: Vec<&Event> = pre.iter().chain([&pb]).chain(&b).collect();
    let (blob_a, ref_a) = side_ref(&[1, 2], fold(&genesis, &ev_a), &ev_a);
    let (blob_b, ref_b) = side_ref(&[3, 4], fold(&genesis, &ev_b), &ev_b);
    assert!(!blob_b.state.users.contains_key(&sid(4)));
    assert!(blob_b.state.users.contains_key(&sid(45)));
    let m = merge(O3, 3, 200, vec![ref_a, ref_b]);
    let post = [probe(o4b, 3, 210)];
    let all: Vec<&Event> = pre
        .iter()
        .chain([&pa, &pb])
        .chain(&a)
        .chain(&b)
        .chain([&m])
        .chain(&post)
        .collect();
    let reference = after_merge(
        merged(&[blob_a, blob_b], &m),
        &post.iter().collect::<Vec<_>>(),
    );
    assert!(!reference.users.contains_key(&sid(4)));
    let o = oracle(&all);
    for own in 1..=4 {
        assert_eq!(expected_on(&o, &all, own), reference, "server {own}");
    }
    // Side A before the Merge: nothing of the new incarnation (its events are foreign there).
    let a_only: Vec<&Event> = pre.iter().chain([&pa, &pb]).chain(&a).chain(&b).collect();
    let o = oracle(&a_only);
    let side_a = expected_on(&o, &a_only, 1);
    assert_eq!(side_a, fold(&genesis, &ev_a));
    assert!(!side_a.users.contains_key(&sid(45)));
}

/// A rival Merge that lost yet carries the next heal (the shape of `flapping_links`):
/// {1,2} | {3} merge (M1, by 1). Server 2, before it holds M1, partitions alone and merges itself
/// with {3} (M2, by 2, reusing {3}'s side state): M1 is lower, so M2 is inert wherever M1 is held.
/// Then 1 merges its branch with the {2,3} branch M2 made (M3, whose cuts cover both). Every
/// server ends on M3: its sides are recomputed (the {2,3} one through M2, which M1 does not
/// invalidate below that side's cut), and the events M3 subsumes do not count, even where they
/// would have made M2 inert.
#[test]
fn a_merge_over_a_rival_that_lost() {
    let pre = [
        opener(O1, 1, 5),
        connect(O1, 2, 10, 1, "u1", "a"),
        connect(O2, 1, 11, 2, "u2", "b"),
        connect(O3, 1, 12, 3, "u3", "c"),
    ];
    let p1 = partition(O1, 3, 100, &[1, 2], &[(O3, 1)]);
    let p3 = partition(O3, 2, 101, &[3], &[(O1, 2), (O2, 1)]);
    let a = vec![
        connect(O1, 4, 110, 11, "x1", "a2"),
        nick(O2, 2, 120, 2, "v2"),
    ];
    let c = vec![connect(O3, 3, 130, 33, "z3", "c2")];
    let genesis = State::genesis(None);
    let ev_a: Vec<&Event> = pre.iter().chain([&p1]).chain(&a).collect();
    let ev_c: Vec<&Event> = pre.iter().chain([&p3]).chain(&c).collect();
    let (blob_a, ref_a) = side_ref(&[1, 2], fold(&genesis, &ev_a), &ev_a);
    let (blob_c, ref_c) = side_ref(&[3], fold(&genesis, &ev_c), &ev_c);
    let m1 = merge(O1, 5, 200, vec![ref_a, ref_c.clone()]);
    // Server 2 has not seen M1 yet.
    let p2 = partition(O2, 3, 205, &[2], &[(O1, 4), (O3, 1)]);
    let y2 = connect(O2, 4, 206, 22, "y2", "b2");
    let ev_b: Vec<&Event> = ev_a.iter().copied().chain([&p2, &y2]).collect();
    let (blob_b, ref_b) = side_ref(&[2], fold(&genesis, &ev_b), &ev_b);
    let m2 = merge(O2, 5, 210, vec![ref_b, ref_c]);
    let n3 = nick(O3, 4, 220, 3, "w3");
    let n1 = nick(O1, 6, 250, 1, "t1");
    let q2 = probe(O2, 6, 260);
    // Server 1's branch after M1: P2 and M2 are inert there, the rest follows M1.
    let m1_state = merged(&[blob_a, blob_c.clone()], &m1);
    let r1_state = after_merge(m1_state, &[&y2, &n3, &n1, &q2]);
    let r1_events: Vec<&Event> = ev_a
        .iter()
        .copied()
        .chain(ev_c.iter().copied())
        .chain([&m1, &p2, &y2, &m2, &n3, &n1, &q2])
        .collect();
    let (blob1, ref1) = side_ref(&[1, 2, 3], r1_state, &r1_events);
    // The {2,3} branch M2 made.
    let m2_state = merged(&[blob_b, blob_c], &m2);
    let r2_state = after_merge(m2_state, &[&n3, &q2]);
    let r2_events: Vec<&Event> = ev_b
        .iter()
        .copied()
        .chain(ev_c.iter().copied())
        .chain([&m2, &n3, &q2])
        .collect();
    let (blob2, ref2) = side_ref(&[2, 3], r2_state, &r2_events);
    let m3 = merge(O1, 7, 300, vec![ref1, ref2]);
    let post = [nick(O3, 5, 305, 33, "s3"), probe(O1, 8, 310)];
    let all: Vec<&Event> = r1_events
        .iter()
        .copied()
        .chain([&m3])
        .chain(&post)
        .collect();
    let reference = after_merge(
        merged(&[blob1, blob2], &m3),
        &post.iter().collect::<Vec<_>>(),
    );
    assert!(reference.nicks.contains_key("y2") && reference.nicks.contains_key("s3"));
    let o = oracle(&all);
    for own in 1..=3 {
        assert_eq!(expected_on(&o, &all, own), reference, "server {own}");
    }
}

/// A Partition emitted before its emitter held the Merge its branch then went through (the shape of `flapping_links`):
/// {1} | {2,3} merge (M1, by 1, which created an event after taking its own side state). Server 2, before
/// it holds M1, partitions alone with an older cut. That Partition does not cover M1, so it is inert wherever M1 is
/// held (split-semantics.md): server 2 stays on M1's branch, applies 1's late event, and
/// partitions again later with a cut that covers M1. Its side state is then the fold of the audit's events up to that
/// cut, and every server ends on the next Merge with one state.
#[test]
fn a_partition_from_before_a_merge_is_inert_on_its_branch() {
    let pre = [
        opener(O1, 1, 5),
        connect(O1, 2, 10, 1, "u1", "a"),
        connect(O2, 1, 11, 2, "u2", "b"),
        connect(O3, 1, 12, 3, "u3", "c"),
    ];
    let pa = partition(O1, 3, 100, &[1], &[(O2, 1), (O3, 1)]);
    let pb = partition(O2, 2, 101, &[2, 3], &[(O1, 2)]);
    let x1 = connect(O1, 4, 110, 11, "x1", "a2");
    let z3 = connect(O3, 2, 111, 33, "z3", "c2");
    let genesis = State::genesis(None);
    let ev_a: Vec<&Event> = pre.iter().chain([&pa, &x1]).collect();
    let ev_b: Vec<&Event> = pre.iter().chain([&pb, &z3]).collect();
    let (blob_a, ref_a) = side_ref(&[1], fold(&genesis, &ev_a), &ev_a);
    let (blob_b, ref_b) = side_ref(&[2, 3], fold(&genesis, &ev_b), &ev_b);
    // After 1 took its side state, before its Merge.
    let late1 = nick(O1, 5, 150, 1, "t1");
    let m1 = merge(O1, 6, 200, vec![ref_a, ref_b]);
    let m1_state = merged(&[blob_a, blob_b], &m1);
    // Server 2 partitions alone with a cut from before M1: inert once M1 is held.
    let pb2 = partition(O2, 3, 205, &[2], &[(O1, 2), (O3, 2)]);
    assert!(matches!(&pb2.payload, Payload::Partition { cut, .. } if cut[&O1] < m1.seq));
    let y2 = connect(O2, 4, 210, 22, "y2", "b2");
    // Server 1 partitions {1,3}, not holding 2's last events.
    let pa2 = partition(O1, 7, 220, &[1, 3], &[(O2, 2), (O3, 2)]);
    // Server 2, on M1's branch, partitions alone again, now with a cut covering M1.
    let pb3 = partition(O2, 5, 225, &[2], &[(O1, 6), (O3, 2)]);
    let s2 = after_merge(m1_state.clone(), &[&late1, &y2, &pb3]);
    let ev_2: Vec<&Event> = ev_a
        .iter()
        .copied()
        .chain(ev_b.iter().copied())
        .chain([&late1, &m1, &pb2, &y2, &pb3])
        .collect();
    let (blob2, ref2) = side_ref(&[2], s2, &ev_2);
    assert_eq!(ref2.cut[&O1], 6, "the cut covers M1");
    // {1,3}'s side state: M1, then 1's late event and its Partition.
    let s13 = after_merge(m1_state, &[&late1, &pa2]);
    let ev_13: Vec<&Event> = ev_a
        .iter()
        .copied()
        .chain(ev_b.iter().copied())
        .chain([&late1, &m1, &pa2])
        .collect();
    let (blob13, ref13) = side_ref(&[1, 3], s13, &ev_13);
    let m2 = merge(O1, 8, 300, vec![ref13, ref2]);
    let post = [probe(O3, 3, 310)];
    let all: Vec<&Event> = ev_13
        .iter()
        .copied()
        .chain([&pb2, &y2, &pb3, &m2])
        .chain(&post)
        .collect();
    let reference = after_merge(
        merged(&[blob13, blob2], &m2),
        &post.iter().collect::<Vec<_>>(),
    );
    assert!(reference.nicks.contains_key("y2") && reference.nicks.contains_key("t1"));
    let o = oracle(&all);
    for own in 1..=3 {
        assert_eq!(expected_on(&o, &all, own), reference, "server {own}");
    }
}

/// A side state whose producer applied a Partition beyond its cut (the shape of
/// `flapping_links`): server 2 holds 1's Partition {1,2} but not 1's earlier event, so
/// its applied seq vector for 1 stops below the Partition while its state carries it.
#[test]
fn a_side_state_whose_cut_leaves_out_a_partition_it_applied() {
    let pre = [
        opener(O1, 1, 5),
        connect(O1, 2, 10, 1, "u1", "a"),
        connect(O2, 1, 11, 2, "u2", "b"),
        connect(O3, 1, 12, 3, "u3", "c"),
    ];
    // Never reaches server 2 before its side state is taken.
    let x1 = connect(O1, 3, 20, 11, "x1", "a2");
    let p12 = partition(O1, 4, 100, &[1, 2], &[(O3, 1)]);
    let p3 = partition(O3, 2, 101, &[3], &[(O1, 2), (O2, 1)]);
    let y2 = connect(O2, 2, 110, 22, "y2", "b2");
    let z3 = connect(O3, 3, 111, 33, "z3", "c2");
    let genesis = State::genesis(None);
    // Server 2's side state: its cut stops at 1's seq 2, its state has the Partition.
    let mut s2 = fold(&genesis, &pre.iter().collect::<Vec<_>>());
    apply(&mut s2, &p12);
    apply(&mut s2, &y2);
    let cut_2: Vec<&Event> = pre.iter().chain([&y2]).collect();
    let (blob2, mut ref2) = side_ref(&[1, 2], s2, &cut_2);
    ref2.max_stamp = y2.stamp;
    assert_eq!(ref2.cut[&O1], 2, "the cut leaves out the Partition");
    let ev_3: Vec<&Event> = pre.iter().chain([&p3, &z3]).collect();
    let (blob3, ref3) = side_ref(&[3], fold(&genesis, &ev_3), &ev_3);
    let m = merge(O3, 4, 200, vec![ref2, ref3]);
    let post = [probe(O1, 5, 210)];
    let all: Vec<&Event> = pre
        .iter()
        .chain([&x1, &p12, &p3, &y2, &z3, &m])
        .chain(&post)
        .collect();
    // 1's events beyond the merged cut follow the Merge: x1 applies there, and the Partition,
    // moved after the Merge, is inert.
    let reference = after_merge(merged(&[blob2, blob3], &m), &[&x1, &post[0]]);
    assert!(reference.nicks.contains_key("x1") && reference.nicks.contains_key("z3"));
    let o = oracle(&all);
    for own in 1..=3 {
        assert_eq!(expected_on(&o, &all, own), reference, "server {own}");
    }
}

/// A side state whose producer held a lower rival Merge (the shape of `flapping_links`): {1} | {2,3} merge
/// (M1, by 1), but 2 and 3 split again before they hold it, and 2 merges {2} with {3} (M2, by 2, stamped after M1).
/// Server 2 then receives M1. 2's Partition lies beyond M1's cut and before it, so M1 takes it back (the heal takes
/// the side as its cut saw it, split-semantics.md) and server 2 follows M1; M2, its
/// rival, loses to the lower M1 and is inert. 2's next side state is M1's branch with 2's later events; its cut covers
/// M1, and the fold of the audit's events up to it reproduces it.
#[test]
fn a_side_state_whose_producer_held_a_lower_rival() {
    let pre = [
        opener(O1, 1, 5),
        connect(O1, 2, 10, 1, "u1", "a"),
        connect(O2, 1, 11, 2, "u2", "b"),
        connect(O3, 1, 12, 3, "u3", "c"),
    ];
    let p1 = partition(O1, 3, 100, &[1], &[(O2, 1), (O3, 1)]);
    let p23 = partition(O2, 2, 101, &[2, 3], &[(O1, 2)]);
    let genesis = State::genesis(None);
    let ev_1: Vec<&Event> = pre.iter().chain([&p1]).collect();
    let ev_23: Vec<&Event> = pre.iter().chain([&p23]).collect();
    let (blob_1, ref_1) = side_ref(&[1], fold(&genesis, &ev_1), &ev_1);
    let (blob_23, ref_23) = side_ref(&[2, 3], fold(&genesis, &ev_23), &ev_23);
    let m1 = merge(O1, 4, 200, vec![ref_1, ref_23]);
    // 2 and 3 split before M1 reaches them.
    let p2 = partition(O2, 3, 150, &[2], &[(O1, 2), (O3, 1)]);
    let y2 = connect(O2, 4, 160, 22, "y2", "b2");
    let p3 = partition(O3, 2, 151, &[3], &[(O1, 2), (O2, 2)]);
    let ev_2: Vec<&Event> = ev_23.iter().copied().chain([&p2, &y2]).collect();
    let ev_3: Vec<&Event> = ev_23.iter().copied().chain([&p3]).collect();
    let (_, ref_2) = side_ref(&[2], fold(&genesis, &ev_2), &ev_2);
    let (_, ref_3) = side_ref(&[3], fold(&genesis, &ev_3), &ev_3);
    let m2 = merge(O2, 5, 250, vec![ref_2, ref_3]);
    // 2's next side state, after one more event: M1 applies (2's and 3's Partitions taken back), M2 is inert.
    let z2 = connect(O2, 6, 260, 23, "z2", "b3");
    let ev_2b: Vec<&Event> = ev_1
        .iter()
        .copied()
        .chain(ev_2.iter().copied())
        .chain([&p3, &m1, &m2, &z2])
        .collect();
    let s2b = after_merge(merged(&[blob_1, blob_23], &m1), &[&y2, &z2]);
    let (_, ref_2b) = side_ref(&[1, 2, 3], s2b.clone(), &ev_2b);
    assert_eq!(ref_2b.cut[&O1], 4, "the cut covers M1");
    let m3 = merge(O3, 3, 300, vec![ref_2b.clone()]);
    let all: Vec<&Event> = pre
        .iter()
        .chain([&p1, &p23, &m1, &p2, &y2, &p3, &m2, &z2, &m3])
        .collect();
    let o = oracle(&all);
    let got = o
        .side_state(None, ref_2b.hash, &mut super::SideStates::default())
        .unwrap_or_else(|e| panic!("{e:#}"));
    assert_eq!(got.state, s2b);
}
