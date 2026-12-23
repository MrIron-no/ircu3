//! Replay on link-up and ReplayRequest serving, and ingest outcomes that must not be forwarded.

use super::*;

// ---- Replay on link-up and ReplayRequest serving ----

/// Feeds `origin(s)`'s events `1..=n` to `node` on `link`.
fn feed(node: &mut Node, link: u64, s: u32, n: u64) {
    for seq in 1..=n {
        node.handle(t(5), bytes(link, &Frame::Event(probe_event(s, seq, seq))));
    }
}

#[test]
fn hello_replays_only_events_the_peer_lacks() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 3);
    feed(&mut n, 1, 3, 2);
    for v in 0..3 {
        inject(&mut n, v, InjectOp::Probe { value: v });
    }
    // hub2 holds hub1's seq 1 already and nothing of hub3. Stamp order:
    // hub3's events (T0 + 5) before hub1's (T0 + 10).
    let out = establish_with(&mut n, 2, 2, BTreeMap::from([(origin(1), 1)]));
    let mut expect = ids(3, 1..=2);
    expect.extend(ids(1, 2..=3));
    assert_eq!(forwarded(&out), BTreeMap::from([(LinkId(2), expect)]));
    // Nothing else is sent: no replay on other links, no gap requests.
    assert_eq!(sent_frames(&out).len(), 1);
    assert!(replay_requests(&out).is_empty());
}

#[test]
fn hello_replays_own_events() {
    let mut n = node(1, 2);
    for v in 0..4 {
        inject(&mut n, v, InjectOp::Probe { value: v });
    }
    let out = establish_with(&mut n, 1, 2, BTreeMap::new());
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(1), ids(1, 1..=4))])
    );
}

#[test]
fn hello_from_peer_holding_everything_sends_nothing() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 3);
    feed(&mut n, 1, 3, 3);
    inject(&mut n, 1, InjectOp::Probe { value: 1 });
    let vector = n.snapshot().seq_vector;
    assert_eq!(
        without_positions(establish_with(&mut n, 2, 2, vector)),
        vec![]
    );
}

#[test]
fn hello_replays_previous_incarnations_of_the_peer() {
    // hub2 restarted: its new incarnation holds nothing, not even its old origin's events.
    let mut n = node(1, 2);
    establish(&mut n, 1, 2);
    feed(&mut n, 1, 2, 3);
    n.handle(t(40), Input::LinkDown { link: LinkId(1) });
    n.up_with_preamble(t(41), LinkId(2), ServerId(2));
    let hello = Hello {
        incarnation: Incarnation(500),
        ..peer_hello(2)
    };
    let out = n.handle(t(41), bytes(2, &Frame::Hello(hello)));
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(2), ids(2, 1..=3))])
    );
}

#[test]
fn replay_request_served_on_its_link_in_seq_order() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 3);
    establish(&mut n, 2, 2);
    feed(&mut n, 1, 3, 5);
    let out = n.handle(t(50), bytes(2, &Frame::ReplayRequest(rr(3, 2, 4))));
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(2), ids(3, 2..=4))])
    );
    assert_eq!(sent_frames(&out).len(), 1, "only the requesting link");
    assert_eq!(n.snapshot().links.len(), 2, "the link stays up");
}

#[test]
fn replay_request_for_own_events_is_served() {
    let mut n = node(1, 2);
    establish(&mut n, 1, 2);
    for v in 0..3 {
        inject(&mut n, v, InjectOp::Probe { value: v });
    }
    let out = n.handle(t(50), bytes(1, &Frame::ReplayRequest(rr(1, 1, 3))));
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(1), ids(1, 1..=3))])
    );
}

#[test]
fn replay_request_clamped_to_contig_and_huge_ranges_are_cheap() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 3);
    establish(&mut n, 2, 2);
    feed(&mut n, 1, 3, 2);
    // seq 4 waits behind the gap at 3: held, but not contiguous, so not served.
    n.handle(t(5), bytes(1, &Frame::Event(probe_event(3, 4, 4))));
    let out = n.handle(t(50), bytes(2, &Frame::ReplayRequest(rr(3, 1, u64::MAX))));
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(2), ids(3, 1..=2))])
    );
    for req in [
        rr(3, u64::MAX, u64::MAX),
        rr(3, 3, u64::MAX),
        rr(3, 2, 1),
        rr(2, 1, u64::MAX),
    ] {
        let out = n.handle(t(51), bytes(2, &Frame::ReplayRequest(req.clone())));
        assert_eq!(out, vec![], "{req:?}");
    }
}

#[test]
fn replay_request_batch_is_capped_at_node_level() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 3);
    establish(&mut n, 2, 2);
    let total = crate::replay::MAX_REPLAY_BATCH + 3;
    feed(&mut n, 1, 3, total);
    let out = n.handle(t(50), bytes(2, &Frame::ReplayRequest(rr(3, 1, total))));
    let sent = &forwarded(&out)[&LinkId(2)];
    assert_eq!(sent.len() as u64, crate::replay::MAX_REPLAY_BATCH);
    assert_eq!(
        sent.last(),
        Some(&(origin(3), crate::replay::MAX_REPLAY_BATCH))
    );
}

#[test]
fn partition_then_heal_converges_two_nodes() {
    let mut m = Mesh::new(2, &[(0, 1)]);
    m.run();
    m.inject(0, 1, 1);
    m.inject(1, 1, 2);
    m.run();
    m.disconnect(0, 1);
    // Both sides keep creating events while apart, including state-changing ones.
    for k in 0..5 {
        m.inject(0, 10 + k, 10 + k);
        m.inject(1, 10 + k, 20 + k);
    }
    m.inject_op(0, 30, connect(1, "alice"), 25);
    m.inject_op(1, 30, connect(2, "alice"), 26);
    m.run();
    assert_ne!(
        m.nodes[0].snapshot().state_hash,
        m.nodes[1].snapshot().state_hash
    );
    let held_before: Vec<_> = (0..2).map(|i| m.held(i)).collect();
    let before = m.received.clone();
    m.connect(0, 1);
    m.run();
    m.assert_converged();
    let snap = m.nodes[0].snapshot();
    assert_eq!(
        snap.seq_vector,
        BTreeMap::from([(origin(1), 7), (origin(2), 7)])
    );
    // Both sides' "alice" collide in the same second: both killed.
    assert_eq!(snap.state.nicks.get("alice"), None);
    // Replay, not reburst: each side receives exactly the events it lacked, once.
    let got = m.received_since(&before);
    for i in 0..2 {
        let missing: BTreeMap<(OriginId, u64), u32> = held_before[1 - i]
            .difference(&held_before[i])
            .map(|&id| (id, 1))
            .collect();
        assert_eq!(missing.len(), 6, "node {i}");
        assert_eq!(got[i], missing, "node {i}");
    }
}

#[test]
fn three_node_partition_heal_converges_without_reburst() {
    // Full mesh hub1, hub2, hub3; partition {hub1, hub2} | {hub3}.
    let mut m = Mesh::new(3, &[(0, 1), (1, 2), (0, 2)]);
    m.run();
    for i in 0..3 {
        m.inject(i, 1, i as u64);
    }
    m.run();
    m.assert_converged();
    let common = m.held(0);
    assert_eq!(common.len(), 3);
    m.disconnect(0, 2);
    m.disconnect(1, 2);
    for k in 0..4 {
        m.inject(0, 10 + k, 100 + k);
        m.inject(1, 10 + k, 200 + k);
        m.inject(2, 10 + k, 300 + k);
    }
    m.run();
    let held_before: Vec<_> = (0..3).map(|i| m.held(i)).collect();
    let before = m.received.clone();
    m.connect(0, 2);
    m.connect(1, 2);
    m.run();
    m.assert_converged();
    let all = m.held(0);
    assert_eq!(all.len(), 3 + 12);
    let got = m.received_since(&before);
    let partition_era: BTreeSet<_> = all.difference(&common).copied().collect();
    for i in 0..3 {
        let missing: BTreeSet<_> = all.difference(&held_before[i]).copied().collect();
        let received: BTreeSet<_> = got[i].keys().copied().collect();
        // Every missing event arrived; no pre-partition event was sent again (no reburst).
        assert!(missing.is_subset(&received), "node {i}");
        assert!(
            received.is_subset(&partition_era),
            "node {i}: pre-partition events resent"
        );
        // Replayed events are flooded onwards like any accepted event, so a node may also get
        // partition-era events it held (hub3 forwards hub1's replay to hub2), but at most once
        // per link.
        let links = m.nodes[i].snapshot().links.len() as u32;
        assert!(
            got[i].values().all(|&c| c <= links),
            "node {i}: {:?}",
            got[i]
        );
    }
    // hub3 lacked hub1's and hub2's 8 partition events and has nothing else to receive.
    assert_eq!(got[2].len(), 8);
}

#[test]
fn single_relink_replay_sends_each_missing_event_once() {
    // hub1 - hub2 - hub3 line; only hub3's link to hub2 goes down, so the relink's replay is
    // the only way events cross and nothing is flooded back over a second path.
    let mut m = Mesh::new(3, &[(0, 1), (1, 2)]);
    m.run();
    m.inject(0, 1, 1);
    m.inject(2, 1, 2);
    m.run();
    m.disconnect(1, 2);
    for k in 0..4 {
        m.inject(0, 10 + k, 100 + k);
        m.inject(2, 10 + k, 300 + k);
    }
    m.run();
    let before = m.received.clone();
    m.connect(1, 2);
    m.run();
    m.assert_converged();
    let got = m.received_since(&before);
    let once = |s: u32| -> BTreeMap<(OriginId, u64), u32> {
        (2..=5).map(|k| ((origin(s), k), 1)).collect()
    };
    assert_eq!(got[2], once(1), "hub3 gets hub1's 4 partition events once");
    assert_eq!(got[1], once(3), "hub2 gets hub3's 4 once");
    assert_eq!(
        got[0],
        once(3),
        "hub1 gets hub3's 4 once, forwarded by hub2"
    );
}

#[test]
fn relink_after_link_flap_replays_and_converges() {
    // hub1 - hub2 - hub3 line; the hub1-hub2 link flaps while hub1 and hub3 create events.
    let mut m = Mesh::new(3, &[(0, 1), (1, 2)]);
    m.run();
    m.disconnect(0, 1);
    for k in 0..3 {
        m.inject(2, 1 + k, k);
        m.inject(0, 1 + k, 10 + k);
    }
    m.run();
    m.connect(0, 1);
    m.run();
    m.assert_converged();
    assert_eq!(m.held(0).len(), 6);
}

// ---- Ingest outcomes that must not be forwarded ----

#[test]
fn key_collision_closes_source_link_and_is_not_forwarded() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 3);
    establish(&mut n, 2, 2);
    // A different event already holds the key hub3's seq 1 will claim (equal stamps are only
    // possible with forged or duplicate stamps; planted directly in the log here).
    let victim = probe_event(3, 1, 7);
    let squatter = Event {
        origin: origin(2),
        seq: 1,
        ..victim.clone()
    };
    assert_eq!(n.log.insert(squatter), InsertOutcome::Applied);
    let out = n.handle(t(5), bytes(1, &Frame::Event(victim)));
    assert_eq!(closes(&out), vec![(LinkId(1), "key collision".to_string())]);
    assert_eq!(forwarded(&out), BTreeMap::new(), "not forwarded");
    let snap = n.snapshot();
    assert_eq!(snap.links.len(), 1, "only the source link is closed");
    assert!(!n.log.contains(origin(3), 1), "not stored");
    assert!(!snap.state.probes.contains(&(origin(3), 7)));
}

#[test]
fn below_base_event_is_held_after_a_local_rebuild_and_forwarded() {
    // Rule R: the log is rebuilt from genesis over the full history and the
    // late event, which is then held, acked and forwarded like any other.
    let mut n = node(1, 3);
    establish(&mut n, 1, 3);
    establish(&mut n, 2, 2);
    let own = created_event(&inject(&mut n, 1, InjectOp::Probe { value: 1 }));
    // Compact past hub3's seq 1 stamp (T0 + 5 < own stamp at T0 + 10), archiving.
    n.log.compact(own.stamp, true);
    let e = probe_event(3, 1, 9);
    assert!(e.stamp <= n.log.base_frontier());
    let out = n.handle(t(12), bytes(1, &Frame::Event(e)));
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(2), ids(3, [1]))]),
        "forwarded"
    );
    assert_eq!(acks_sent(&out), vec![(LinkId(1), origin(3), 1)]);
    assert_eq!(closes(&out), vec![]);
    let snap = n.snapshot();
    assert_eq!(snap.counters.below_base, 1);
    assert_eq!(snap.counters.history_rebuilds, 1);
    assert_eq!(snap.counters.adoptions, 0);
    assert_eq!(snap.phase, Phase::Ready);
    assert_eq!(snap.base_frontier, Stamp::ZERO);
    assert!(snap.state.probes.contains(&(origin(3), 9)));
    assert!(snap.state.probes.contains(&(origin(1), 1)));
}

#[test]
fn below_base_event_with_pruned_history_falls_back_to_adoption() {
    // Dormant fallback: without the full history (pruned; impossible while
    // no node prunes) the rebuild cannot run; the node adopts and the event is neither
    // forwarded nor acked.
    let mut n = node(1, 3);
    establish(&mut n, 1, 3);
    establish(&mut n, 2, 2);
    let own = created_event(&inject(&mut n, 1, InjectOp::Probe { value: 1 }));
    n.log.compact(own.stamp, false);
    let out = n.handle(t(12), bytes(1, &Frame::Event(probe_event(3, 1, 9))));
    assert_eq!(forwarded(&out), BTreeMap::new(), "not forwarded");
    assert_eq!(acks_sent(&out), vec![]);
    assert_eq!(closes(&out), vec![]);
    let snap = n.snapshot();
    assert_eq!(snap.counters.below_base, 1);
    assert_eq!(snap.counters.history_rebuilds, 0);
    assert_eq!(snap.counters.adoptions, 1);
    assert_eq!(snap.phase, Phase::Adopting);
}
