//! Delivery: per-origin FIFO, gaps, dedup.

use super::*;

// ---- Delivery: per-origin FIFO, gaps, dedup ----

#[test]
fn out_of_order_held_until_gap_filled() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let out = n.handle(t(5), bytes(1, &Frame::Event(probe_event(2, 2, 22))));
    // Held: not applied, not forwarded, not in the seq vector or the log.
    assert_eq!(forwarded(&out), BTreeMap::new());
    let snap = n.snapshot();
    assert!(snap.state.probes.is_empty());
    assert_eq!(snap.seq_vector.get(&origin(2)), None);
    assert_eq!(snap.log_len, 0);
    // The gap fills: both are applied and forwarded in seq order.
    let out = n.handle(t(6), bytes(1, &Frame::Event(probe_event(2, 1, 11))));
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(2), vec![(origin(2), 1), (origin(2), 2)])])
    );
    assert_eq!(replay_requests(&out), vec![]);
    let snap = n.snapshot();
    assert!(snap.state.probes.contains(&(origin(2), 11)));
    assert!(snap.state.probes.contains(&(origin(2), 22)));
    assert_eq!(snap.seq_vector.get(&origin(2)), Some(&2));
    assert_eq!(snap.log_len, 2);
}

#[test]
fn gap_request_sent_to_source_link() {
    let mut n = node(1, 4);
    establish(&mut n, 10, 2);
    establish(&mut n, 11, 3);
    establish(&mut n, 12, 4);
    let out = n.handle(t(5), bytes(11, &Frame::Event(probe_event(2, 3, 3))));
    assert_eq!(replay_requests(&out), vec![(LinkId(11), rr(2, 1, 2))]);
    assert_eq!(gap_timers(&out), vec![(origin(2), (5 + 1_000) * 1_000_000)]);
    assert_eq!(out.len(), 2, "request and timer only: {out:?}");
    assert_eq!(n.snapshot().counters.gap_requests, 1);
}

#[test]
fn gap_request_retried_on_other_link_after_1000ms() {
    let mut n = node(1, 4);
    establish(&mut n, 10, 2);
    establish(&mut n, 11, 3);
    establish(&mut n, 12, 4);
    n.handle(t(5), bytes(11, &Frame::Event(probe_event(2, 3, 3))));
    let out = gap_retry(&mut n, 1_005, 2);
    assert_eq!(replay_requests(&out), vec![(LinkId(12), rr(2, 1, 2))]);
    assert_eq!(gap_timers(&out), vec![(origin(2), 2_005 * 1_000_000)]);
    // Retries go round the established links in ascending order, wrapping.
    let out = gap_retry(&mut n, 2_005, 2);
    assert_eq!(replay_requests(&out), vec![(LinkId(10), rr(2, 1, 2))]);
    let out = gap_retry(&mut n, 3_005, 2);
    assert_eq!(replay_requests(&out), vec![(LinkId(11), rr(2, 1, 2))]);
    assert_eq!(n.snapshot().counters.gap_requests, 4);
}

#[test]
fn gap_retry_honours_configured_interval() {
    let mut n = node_with(1, 3, |c| c.gap_retry_ms = 250);
    establish(&mut n, 1, 2);
    let out = n.handle(t(5), bytes(1, &Frame::Event(probe_event(2, 2, 2))));
    assert_eq!(gap_timers(&out), vec![(origin(2), 255 * 1_000_000)]);
}

#[test]
fn duplicate_via_second_path_dropped() {
    let mut n = node(1, 4);
    establish(&mut n, 10, 2);
    establish(&mut n, 11, 3);
    establish(&mut n, 12, 4);
    let ev = probe_event(2, 1, 1);
    let out = n.handle(t(5), bytes(10, &Frame::Event(ev.clone())));
    assert_eq!(
        forwarded(&out).keys().copied().collect::<Vec<_>>(),
        vec![LinkId(11), LinkId(12)]
    );
    assert_eq!(n.handle(t(6), bytes(11, &Frame::Event(ev))), vec![]);
    // A pending (out-of-order) event arriving again is a duplicate too: no second request.
    let ev3 = probe_event(2, 3, 3);
    let out = n.handle(t(7), bytes(10, &Frame::Event(ev3.clone())));
    assert_eq!(replay_requests(&out).len(), 1);
    assert_eq!(n.handle(t(8), bytes(12, &Frame::Event(ev3))), vec![]);
    let snap = n.snapshot();
    assert_eq!(snap.counters.duplicates_dropped, 2);
    assert_eq!(snap.counters.gap_requests, 1);
    assert_eq!(snap.log_len, 1);
}

#[test]
fn pending_buffer_cap_drops_excess_and_requests_it_later() {
    let mut n = node_with(1, 3, |c| c.replay_buffer_max_events = 2);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    for seq in [3, 4, 5] {
        n.handle(t(5), bytes(1, &Frame::Event(probe_event(2, seq, seq))));
    }
    // seq 5 did not fit; filling 1..2 releases 3 and 4 only.
    for seq in [1, 2] {
        n.handle(t(6), bytes(1, &Frame::Event(probe_event(2, seq, seq))));
    }
    let snap = n.snapshot();
    assert_eq!(snap.seq_vector.get(&origin(2)), Some(&4));
    assert!(!snap.state.probes.contains(&(origin(2), 5)));
    assert_eq!(snap.log_len, 4);
    // The dropped event is still wanted: the retry asks for it.
    let out = gap_retry(&mut n, 1_005, 2);
    assert_eq!(replay_requests(&out), vec![(LinkId(2), rr(2, 5, 5))]);
    // It is accepted when it arrives again, and the want is gone.
    n.handle(t(1_010), bytes(2, &Frame::Event(probe_event(2, 5, 5))));
    assert_eq!(n.snapshot().seq_vector.get(&origin(2)), Some(&5));
    assert_eq!(gap_retry(&mut n, 2_005, 2), vec![]);
}

/// `probe_event(s, seq, seq)` of hub`s`'s incarnation `inc`.
fn probe_of_inc(s: u32, inc: u64, seq: u64) -> Event {
    let e = probe_event(s, seq, seq);
    Event {
        origin: OriginId {
            server: ServerId(s),
            incarnation: Incarnation(inc),
        },
        stamp: Stamp {
            incarnation: Incarnation(inc),
            ..e.stamp
        },
        ..e
    }
}

/// M1: a peer flooding out-of-order events of made-up incarnations of a member gets pending
/// room for two of them; the rest is dropped without a gap request.
#[test]
fn out_of_order_events_of_unknown_incarnations_are_capped_per_server() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    for inc in 1_000..1_010 {
        n.handle(t(5), bytes(2, &Frame::Event(probe_of_inc(2, inc, 7))));
    }
    let pending: Vec<u64> = (1_000..1_010)
        .filter(|&inc| {
            n.delivery.pending_len(OriginId {
                server: ServerId(2),
                incarnation: Incarnation(inc),
            }) > 0
        })
        .collect();
    assert_eq!(pending, vec![1_000, 1_001]);
    assert_eq!(n.snapshot().counters.pending_dropped, 8);
    // hub2's current incarnation (from its Hello) is never refused.
    let out = n.handle(t(6), bytes(1, &Frame::Event(probe_event(2, 3, 3))));
    assert_eq!(replay_requests(&out), vec![(LinkId(1), rr(2, 1, 2))]);
    assert_eq!(n.delivery.pending_len(origin(2)), 1);
    assert!(n.links.contains_key(&LinkId(2)), "dropping does not close");
}

/// M1: out-of-order events from one link beyond its pending byte cap close that link.
#[test]
fn pending_bytes_over_the_link_cap_close_the_link() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let one = ircu3_core::encoding::encode(&probe_event(2, 3, 3)).len() as u64;
    n.delivery.set_byte_caps(100 * one, 2 * one);
    for seq in [3, 4] {
        let out = n.handle(t(5), bytes(1, &Frame::Event(probe_event(2, seq, seq))));
        assert_eq!(closes(&out), vec![]);
    }
    let out = n.handle(t(5), bytes(1, &Frame::Event(probe_event(2, 5, 5))));
    assert_eq!(
        closes(&out),
        vec![(LinkId(1), "pending buffer overflow".into())]
    );
    // Another link still delivers.
    for seq in 1..=5 {
        n.handle(t(6), bytes(2, &Frame::Event(probe_event(2, seq, seq))));
    }
    assert_eq!(n.delivery.contig(origin(2)), 5);
}

/// M1: an origin whose gap no peer serves is given up after `MAX_GAP_RETRIES` retries.
#[test]
fn unserved_gap_expires_its_pending_events() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let o = OriginId {
        server: ServerId(2),
        incarnation: Incarnation(5_000),
    };
    n.handle(t(5), bytes(1, &Frame::Event(probe_of_inc(2, 5_000, 9))));
    assert_eq!(n.delivery.pending_len(o), 1);
    let retry = |n: &mut Node, ms: u64| {
        n.handle(
            t(ms),
            Input::TimerFired {
                timer: TimerId::GapRetry { origin: o },
            },
        )
    };
    for i in 1..crate::delivery::MAX_GAP_RETRIES {
        let out = retry(&mut n, 1_000 * u64::from(i));
        assert_eq!(
            gap_timers(&out),
            vec![(o, (1_000 * u64::from(i) + 1_000) * MS)]
        );
    }
    let out = retry(&mut n, 100_000);
    assert_eq!(gap_timers(&out), vec![]);
    assert_eq!(n.delivery.pending_len(o), 0);
    assert_eq!(n.snapshot().counters.pending_expired, 1);
}

#[test]
fn replay_request_ranges_coalesced() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let mut requests = Vec::new();
    for seq in [3, 5, 7] {
        let out = n.handle(t(5), bytes(1, &Frame::Event(probe_event(2, seq, seq))));
        requests.extend(replay_requests(&out));
    }
    // One request in flight per origin; later gaps widen it instead of adding requests.
    assert_eq!(requests, vec![(LinkId(1), rr(2, 1, 2))]);
    let out = gap_retry(&mut n, 1_005, 2);
    assert_eq!(replay_requests(&out), vec![(LinkId(2), rr(2, 1, 6))]);
    assert_eq!(n.snapshot().counters.gap_requests, 2);
}

#[test]
fn gap_filled_by_other_link_cancels_retry() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let out = n.handle(t(5), bytes(1, &Frame::Event(probe_event(2, 2, 2))));
    assert_eq!(replay_requests(&out), vec![(LinkId(1), rr(2, 1, 1))]);
    // The missing event arrives on link 2 (flooded via hub3), not from the requested link.
    n.handle(t(6), bytes(2, &Frame::Event(probe_event(2, 1, 1))));
    assert_eq!(n.snapshot().seq_vector.get(&origin(2)), Some(&2));
    assert_eq!(gap_retry(&mut n, 1_005, 2), vec![]);
    assert_eq!(n.snapshot().counters.gap_requests, 1);
}

#[test]
fn gap_retry_after_source_link_down_uses_remaining_link() {
    let mut n = node(1, 4);
    establish(&mut n, 10, 2);
    establish(&mut n, 11, 3);
    establish(&mut n, 12, 4);
    n.handle(t(5), bytes(12, &Frame::Event(probe_event(2, 2, 2))));
    n.handle(t(6), Input::LinkDown { link: LinkId(12) });
    let out = gap_retry(&mut n, 1_005, 2);
    assert_eq!(replay_requests(&out), vec![(LinkId(10), rr(2, 1, 1))]);
    // With every link gone the retry sends nothing and arms no timer.
    n.handle(t(1_006), Input::LinkDown { link: LinkId(10) });
    n.handle(t(1_006), Input::LinkDown { link: LinkId(11) });
    assert_eq!(gap_retry(&mut n, 2_005, 2), vec![]);
}

#[test]
fn gap_retry_for_unknown_origin_is_noop() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    assert_eq!(gap_retry(&mut n, 1_005, 3), vec![]);
}

#[test]
fn multipath_reordering_is_repaired_by_fifo() {
    // hub1 sends seq 1 and seq 2; hub3 gets seq 2 via hub2 before seq 1 on the direct link.
    let mut n3 = node(3, 3);
    establish(&mut n3, 1, 1);
    establish(&mut n3, 2, 2);
    let e1 = probe_event(1, 1, 1);
    let e2 = probe_event(1, 2, 2);
    let out = n3.handle(t(5), bytes(2, &Frame::Event(e2.clone())));
    assert_eq!(replay_requests(&out), vec![(LinkId(2), rr(1, 1, 1))]);
    let out = n3.handle(t(5), bytes(1, &Frame::Event(e1)));
    // Each released event is forwarded on every link except the one it arrived on.
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([
            (LinkId(1), vec![(origin(1), 2)]),
            (LinkId(2), vec![(origin(1), 1)]),
        ])
    );
    // seq 2 again from hub1 itself: not forwarded, only re-acked (lost-ack recovery).
    let out = n3.handle(t(6), bytes(1, &Frame::Event(e2)));
    assert_eq!(forwarded(&out), BTreeMap::new());
    assert_eq!(acks_sent(&out), vec![(LinkId(1), origin(1), 2)]);
    let snap = n3.snapshot();
    assert_eq!(snap.seq_vector.get(&origin(1)), Some(&2));
    assert_eq!(snap.state.probes.len(), 2);
    assert_eq!(gap_retry(&mut n3, 1_005, 1), vec![]);
}

#[test]
fn equal_origin_stamp_closes_link_and_discards_event() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    n.handle(t(5), bytes(1, &Frame::Event(stamped(2, 1, 11, T0 + 5, 0))));
    let out = n.handle(t(6), bytes(2, &Frame::Event(stamped(2, 2, 22, T0 + 5, 0))));
    assert_eq!(
        out,
        vec![Output::Close {
            link: LinkId(2),
            reason: "non-monotonic stamp".into(),
        }]
    );
    let snap = n.snapshot();
    assert_eq!(snap.seq_vector.get(&origin(2)), Some(&1));
    assert!(!snap.state.probes.contains(&(origin(2), 22)));
    assert_eq!(snap.log_len, 1);
    assert_eq!(snap.links.len(), 1);
    // A correct seq 2 on the remaining link is accepted.
    let out = n.handle(t(7), bytes(1, &Frame::Event(stamped(2, 2, 23, T0 + 5, 1))));
    assert_eq!(closes(&out), vec![]);
    assert!(n.snapshot().state.probes.contains(&(origin(2), 23)));
}

#[test]
fn lower_origin_stamp_closes_link() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.handle(t(5), bytes(1, &Frame::Event(stamped(2, 1, 11, T0 + 5, 3))));
    let out = n.handle(t(6), bytes(1, &Frame::Event(stamped(2, 2, 22, T0 + 5, 2))));
    assert_eq!(
        closes(&out),
        vec![(LinkId(1), "non-monotonic stamp".into())]
    );
    assert_eq!(n.snapshot().seq_vector.get(&origin(2)), Some(&1));
    assert!(!n.snapshot().state.probes.contains(&(origin(2), 22)));
}

#[test]
fn equal_stamp_in_pending_chain_releases_prefix_and_closes_offender_link() {
    let mut n = node(1, 4);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    establish(&mut n, 3, 4);
    n.handle(t(5), bytes(1, &Frame::Event(stamped(2, 2, 22, T0 + 5, 1))));
    // seq 3 repeats seq 2's stamp.
    n.handle(t(5), bytes(2, &Frame::Event(stamped(2, 3, 33, T0 + 5, 1))));
    let out = n.handle(t(6), bytes(1, &Frame::Event(stamped(2, 1, 11, T0 + 5, 0))));
    assert_eq!(
        closes(&out),
        vec![(LinkId(2), "non-monotonic stamp".into())]
    );
    // 1 and 2 are released and forwarded (not to the closed link); 3 is discarded.
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(3), vec![(origin(2), 1), (origin(2), 2)])])
    );
    let snap = n.snapshot();
    assert_eq!(snap.seq_vector.get(&origin(2)), Some(&2));
    assert!(snap.state.probes.contains(&(origin(2), 22)));
    assert!(!snap.state.probes.contains(&(origin(2), 33)));
    assert_eq!(snap.log_len, 2);
}

#[test]
fn new_incarnation_with_lower_stamps_is_not_a_violation() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let mut old = stamped(2, 1, 11, T0 + 500, 0);
    old.origin.incarnation = Incarnation(1);
    old.stamp.incarnation = Incarnation(1);
    n.handle(t(5), bytes(1, &Frame::Event(old.clone())));
    let out = n.handle(t(6), bytes(1, &Frame::Event(stamped(2, 1, 22, T0 + 5, 0))));
    assert_eq!(closes(&out), vec![]);
    let snap = n.snapshot();
    assert!(snap.state.probes.contains(&(old.origin, 11)));
    assert!(snap.state.probes.contains(&(origin(2), 22)));
}
