//! Watermark, compaction and the replay-buffer limit.

use super::*;

// ---- Watermark, compaction and the replay-buffer limit ----

#[test]
fn beacon_carries_local_frontier_and_snapshot_reports_watermark() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    n.handle(t(100), bytes(1, &Frame::Event(event_at(2, 1, 50))));
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(beacon_at(2, 1, 1, 80, 70)))),
    );
    n.handle(
        t(100),
        bytes(2, &Frame::Digest(Digest::from(beacon_at(3, 1, 0, 90, 60)))),
    );
    let hash = n.snapshot().state_hash;
    let out = tick(&mut n, 500);
    let b = &sent_beacons(&out)[&LinkId(1)][0];
    // F = min(own beacon stamp, term(hub2) = 80, term(hub3) = 90).
    assert_eq!(b.frontier, stamp_of(2, T0 + 80, 0));
    let snap = n.snapshot();
    assert_eq!(snap.frontier, Some(b.frontier));
    // W = min(F, hub2's frontier 70, hub3's frontier 60); hub2's event at 50 is compacted.
    let w = stamp_of(3, T0 + 60, 0);
    assert_eq!(snap.watermark, Some(w));
    assert_eq!(snap.base_frontier, w);
    assert_eq!(snap.counters.compactions, 1);
    assert_eq!(snap.log_len, 0);
    assert_eq!(snap.state_hash, hash, "compaction keeps the state");
}

#[test]
fn frontier_unknown_until_every_member_origin_is_known() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(beacon_at(2, 1, 0, 80, 70)))),
    );
    let out = tick(&mut n, 500);
    assert_eq!(sent_beacons(&out)[&LinkId(1)][0].frontier, Stamp::ZERO);
    let snap = n.snapshot();
    assert_eq!((snap.frontier, snap.watermark), (None, None));
    assert_eq!(snap.counters.compactions, 0);
}

#[test]
fn beacon_frontier_above_its_hlc_is_not_trusted() {
    let mut n = node(1, 2);
    establish(&mut n, 1, 2);
    n.handle(
        t(100),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_at(2, 1, 0, 80, 50_000))),
        ),
    );
    // An own event after the beacon lifts our own term above it.
    inject(&mut n, 1, InjectOp::Probe { value: 1 });
    tick(&mut n, 500);
    assert_eq!(n.snapshot().watermark, Some(stamp_of(2, T0 + 80, 0)));
}

#[test]
fn unusable_beacon_does_not_advance_the_watermark() {
    let mut n = node(1, 2);
    establish(&mut n, 1, 2);
    n.handle(t(100), bytes(1, &Frame::Event(event_at(2, 1, 50))));
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(beacon_at(2, 1, 1, 80, 80)))),
    );
    // hub2 announces seq 2, which we lack: its promise and frontier do not count yet.
    n.handle(
        t(200),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_at(2, 2, 2, 300, 300))),
        ),
    );
    tick(&mut n, 500);
    assert_eq!(n.snapshot().watermark, Some(stamp_of(2, T0 + 80, 0)));
    // Once seq 2 arrives, the next tick promotes the beacon.
    n.handle(t(600), bytes(1, &Frame::Event(event_at(2, 2, 200))));
    tick(&mut n, 1_000);
    assert_eq!(n.snapshot().watermark, Some(stamp_of(2, T0 + 300, 0)));
}

#[test]
fn compaction_always_archives_and_never_prunes() {
    // Design §7.10.10 (history invariant H): every compaction archives and nothing is ever
    // pruned, so compacted events stay servable (a restarted node joins by replay alone) and
    // a new link's Hello reports nothing pruned.
    let mut n = node(1, 2);
    establish(&mut n, 1, 2);
    feed_at(&mut n, 1, 2, &[10, 20, 30]);
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(beacon_at(2, 1, 3, 40, 40)))),
    );
    tick(&mut n, 500);
    let snap = n.snapshot();
    assert_eq!((snap.log_len, snap.archive_len), (0, 3));
    assert_eq!(n.log.pruned(), BTreeMap::new());
    let out = n.handle(t(600), bytes(1, &Frame::ReplayRequest(rr(2, 1, 3))));
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(1), ids(2, 1..=3))])
    );
    // A fresh peer's Hello replay gets them too.
    let out = establish_with(&mut n, 5, 2, BTreeMap::new());
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(5), ids(2, 1..=3))])
    );
    let out = n.up_with_preamble(t(700), LinkId(6), ServerId(2));
    let Some(Frame::Hello(h)) = sent_frames(&out)[&LinkId(6)].first().cloned() else {
        panic!("expected a Hello");
    };
    assert_eq!(h.pruned, BTreeMap::new());
    assert_eq!(n.snapshot().pruned, BTreeMap::new());
}

#[test]
fn buffer_over_limit_without_candidates_counts_ticks() {
    let mut n = node_with(1, 3, |c| c.replay_buffer_max_events = 2);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    for v in 0..3 {
        inject(&mut n, v, InjectOp::Probe { value: v });
    }
    // Everyone is reachable, but their beacons predate our events: W stays below them.
    n.handle(
        t(400),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 1, 0)))),
    );
    n.handle(
        t(400),
        bytes(2, &Frame::Digest(Digest::from(peer_beacon(3, 1, 0)))),
    );
    let out = tick(&mut n, 500);
    assert!(!out.iter().any(|o| matches!(o, Output::Created { .. })));
    assert_eq!(n.snapshot().counters.buffer_over_limit_ticks, 1);
    assert_eq!(n.snapshot().log_len, 3);
    tick(&mut n, 1_000);
    assert_eq!(n.snapshot().counters.buffer_over_limit_ticks, 2);
}

#[test]
fn excluded_node_emits_no_exclude() {
    let mut n = node_with(1, 3, |c| c.replay_buffer_max_events = 2);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    // hub2 excluded us at 0; our later events are unplaced.
    n.handle(
        t(5),
        bytes(1, &Frame::Event(exclude_event(2, 1, 5, origin(1), 0))),
    );
    for v in 0..3 {
        let out = inject(&mut n, v, InjectOp::Probe { value: v });
        assert!(matches!(out.first(), Some(Output::Created { .. })));
    }
    assert_eq!(n.snapshot().unplaced, BTreeMap::from([(origin(1), 3)]));
    tick(&mut n, 3_000);
    assert_eq!(excludes_created(&n), vec![]);
}

#[test]
fn lagging_node_waits_for_events_below_foreign_cutoff() {
    // hub2 excluded hub3 at cutoff 5, holding hub3's events 1..=5. We hold only 1..=2 when the
    // Exclude arrives: hub3 stays counted, and W stays below (hub3, 3) until we hold it.
    let mut m = node(1, 3);
    establish(&mut m, 1, 2);
    establish(&mut m, 2, 3);
    feed_at(&mut m, 2, 3, &[100, 200]);
    m.handle(
        t(260),
        bytes(
            2,
            &Frame::Digest(Digest::from(beacon_at(3, 1, 2, 250, 250))),
        ),
    );
    m.handle(
        t(2_900),
        bytes(1, &Frame::Event(exclude_event(2, 1, 1_000, origin(3), 5))),
    );
    m.handle(
        t(2_900),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_at(2, 1, 1, 2_000, 1_900))),
        ),
    );
    tick(&mut m, 3_000);
    let snap = m.snapshot();
    assert!(snap.state.excluded.contains_key(&origin(3)));
    assert_eq!(snap.reachable, vec![ServerId(1), ServerId(2)]);
    let w = snap.watermark.expect("watermark");
    assert!(w < event_at(3, 3, 300).stamp, "{w:?}");
    assert_eq!(w, stamp_of(3, T0 + 250, 0));
    // What was compacted is archived.
    assert_eq!(snap.archive_len, 2);
    // hub3's events 3..=5 arrive through hub2: placed at their own stamps, above the base.
    for seq in 3..=5 {
        m.handle(
            t(3_100),
            bytes(1, &Frame::Event(event_at(3, seq, 100 * seq))),
        );
    }
    m.handle(
        t(3_400),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_at(2, 2, 1, 3_300, 3_200))),
        ),
    );
    tick(&mut m, 3_500);
    let snap = m.snapshot();
    assert_eq!(snap.counters.below_base, 0);
    assert_eq!(snap.counters.base_conflicts, 0);
    // hub3 is settled: W moves on past its events.
    assert_eq!(snap.watermark, Some(stamp_of(2, T0 + 3_200, 0)));
    assert!(m.log.contains(origin(3), 5));
    assert!(m.log.get(origin(3), 5).is_some(), "archived");
    assert_eq!(snap.log_len, 0);
}

#[test]
fn mesh_compacts_below_watermark_and_converges() {
    // Held at rules 1, so the log holds the probes alone (no `ActivateRules`).
    let mut m = Mesh::new_with(3, &[(0, 1), (1, 2), (0, 2)], |c| {
        c.max_rules_version = ircu3_core::rules::INITIAL_RULES;
    });
    m.run();
    for k in 1..=10u64 {
        let ms = k * 500 - 100;
        m.now_ms = ms;
        m.inject_op((k % 3) as usize, k, InjectOp::Probe { value: k }, ms);
        m.run();
        m.tick_all(k * 500);
    }
    m.assert_converged();
    for (i, n) in m.nodes.iter().enumerate() {
        let snap = n.snapshot();
        assert!(snap.counters.compactions > 0, "node {i}");
        let (w, f) = (
            snap.watermark.expect("watermark"),
            snap.frontier.expect("frontier"),
        );
        assert!(w <= f, "node {i}: {w:?} {f:?}");
        assert!(snap.base_frontier > Stamp::ZERO, "node {i}");
        assert!(snap.log_len < 10, "node {i}: {}", snap.log_len);
        // Everything compacted is archived; nothing is pruned.
        assert_eq!(snap.log_len + snap.archive_len, 10, "node {i}");
        assert_eq!(snap.pruned, BTreeMap::new(), "node {i}");
        assert_eq!(snap.state.probes.len(), 10, "node {i}");
        assert_eq!(snap.counters.below_base, 0, "node {i}");
        assert_eq!(snap.counters.buffer_over_limit_ticks, 0, "node {i}");
    }
}
