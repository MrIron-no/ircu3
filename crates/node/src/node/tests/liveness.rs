//! Liveness: beacons and the reachable set.

use super::*;

// ---- Liveness: beacons and the reachable set ----

#[test]
fn beacon_every_interval() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let out = tick(&mut n, 500);
    let beacons = sent_beacons(&out);
    assert_eq!(beacons.len(), 2, "sent on every established link");
    let b = &beacons[&LinkId(1)][0];
    assert_eq!(beacons[&LinkId(2)], vec![b.clone()]);
    assert_eq!(b.origin, origin(1));
    assert_eq!(b.beacon_no, 1);
    assert_eq!(b.last_seq, 0);
    assert_eq!(b.hlc.origin(), origin(1));
    assert_eq!(b.hlc.wall_ms, T0 + 500);
    // Nothing heard from hub2 or hub3 yet: their terms are zero, so the frontier is too.
    assert_eq!(b.frontier, Stamp::ZERO);
    assert_eq!(
        b.max_rules_version,
        crate::config::DEFAULT_MAX_RULES_VERSION
    );
    assert_eq!(b.view, BTreeMap::from([(ServerId(1), 1)]));
    assert_eq!(beacon_timers(&out), vec![1_000 * MS]);

    let out = tick(&mut n, 1_000);
    let b2 = &sent_beacons(&out)[&LinkId(1)][0];
    assert_eq!(b2.beacon_no, 2);
    assert!(b2.hlc > b.hlc);
    assert_eq!(beacon_timers(&out), vec![1_500 * MS]);
}

#[test]
fn beacon_rearmed_after_timer_fired_without_links() {
    let mut n = node(1, 3);
    let out = tick(&mut n, 500);
    assert!(sent_frames(&out).is_empty());
    assert_eq!(beacon_timers(&out), vec![1_000 * MS]);
    // A late firing keeps the schedule: the next tick is due at 1500 ms, not 1200 + 500.
    let out = tick(&mut n, 1_200);
    assert_eq!(beacon_timers(&out), vec![1_500 * MS]);
}

#[test]
fn beacon_interval_honours_config() {
    let mut n = node_with(1, 3, |c| c.heartbeat_interval_ms = 200);
    let out = tick(&mut n, 200);
    assert_eq!(beacon_timers(&out), vec![400 * MS]);
}

#[test]
fn beacon_last_seq_is_last_own_seq() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    inject(&mut n, 1, InjectOp::Probe { value: 1 });
    inject(&mut n, 2, InjectOp::Probe { value: 2 });
    let out = tick(&mut n, 500);
    assert_eq!(sent_beacons(&out)[&LinkId(1)][0].last_seq, 2);
}

#[test]
fn beacon_view_lists_heard_members() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 4, 0)))),
    );
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(3, 7, 0)))),
    );
    let out = tick(&mut n, 500);
    assert_eq!(
        sent_beacons(&out)[&LinkId(1)][0].view,
        BTreeMap::from([(ServerId(1), 1), (ServerId(2), 4), (ServerId(3), 7)])
    );
}

#[test]
fn beacon_not_stored_in_log() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let before = n.snapshot();
    tick(&mut n, 500);
    n.handle(
        t(510),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 1, 0)))),
    );
    let after = n.snapshot();
    assert_eq!(after.log_len, 0);
    assert_eq!(after.seq_vector, before.seq_vector);
    assert_eq!(after.state_hash, before.state_hash);
    assert_eq!(after.counters.events_applied, 0);
    assert!(n.audit(0).events.is_empty(), "a beacon is not an own event");
}

#[test]
fn received_beacon_forwarded_to_other_links_only() {
    let mut n = node(1, 4);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    establish(&mut n, 3, 4);
    let b = peer_beacon(2, 1, 0);
    let out = n.handle(t(100), bytes(1, &Frame::Digest(Digest::from(b.clone()))));
    assert_eq!(
        sent_beacons(&out),
        BTreeMap::from([(LinkId(2), vec![b.clone()]), (LinkId(3), vec![b])])
    );
    assert!(closes(&out).is_empty());
}

#[test]
fn beacon_dedup_across_two_paths() {
    let mut n = node(1, 4);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    establish(&mut n, 3, 4);
    // Hub4's beacon arrives via hub2, then the same beacon via hub3.
    let b = peer_beacon(4, 1, 0);
    let first = n.handle(t(100), bytes(1, &Frame::Digest(Digest::from(b.clone()))));
    assert_eq!(sent_beacons(&first).len(), 2);
    let second = n.handle(t(101), bytes(2, &Frame::Digest(Digest::from(b))));
    assert_eq!(second, vec![], "duplicate is not forwarded again");
    // An older beacon arriving late over another path is stale.
    n.handle(
        t(102),
        bytes(3, &Frame::Digest(Digest::from(peer_beacon(4, 3, 0)))),
    );
    let stale = n.handle(
        t(103),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(4, 2, 0)))),
    );
    assert_eq!(stale, vec![]);
}

#[test]
fn own_beacon_echo_is_dropped() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let out = tick(&mut n, 500);
    let own = sent_beacons(&out)[&LinkId(1)][0].clone();
    assert_eq!(
        n.handle(t(510), bytes(1, &Frame::Digest(Digest::from(own.clone())))),
        vec![]
    );
    // A forged own beacon with a higher number is not forwarded either.
    let forged = Beacon {
        beacon_no: 99,
        ..own
    };
    assert_eq!(
        n.handle(t(511), bytes(1, &Frame::Digest(Digest::from(forged)))),
        vec![]
    );
    assert_eq!(n.snapshot().links.len(), 2);
}

#[test]
fn beacon_from_unknown_origin_closes_link() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let mut b = peer_beacon(2, 1, 0);
    b.origin.server = ServerId(9);
    b.hlc.server = ServerId(9);
    b.frontier = b.hlc;
    let out = n.handle(t(100), bytes(1, &Frame::Digest(Digest::from(b))));
    assert_eq!(
        closes(&out),
        vec![(LinkId(1), "unknown origin".to_string())]
    );
    assert!(sent_beacons(&out).is_empty(), "not forwarded");
    assert_eq!(n.snapshot().links.len(), 1);
}

#[test]
fn beacon_stamp_origin_mismatch_closes_link() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let mut b = peer_beacon(2, 1, 0);
    b.hlc = stamp_of(3, T0 + 5, 0);
    let out = n.handle(t(100), bytes(1, &Frame::Digest(Digest::from(b))));
    assert_eq!(
        closes(&out),
        vec![(LinkId(1), "stamp origin mismatch".to_string())]
    );
    assert!(sent_beacons(&out).is_empty());
    assert_eq!(reachable(&n), vec![1]);
}

#[test]
fn beacon_stamp_too_far_in_future_closes_link_and_is_not_observed() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let mut b = peer_beacon(2, 1, 0);
    b.hlc = stamp_of(2, T0 + 100 + MAX_FUTURE_SKEW_MS + 1, 0);
    let out = n.handle(t(100), bytes(1, &Frame::Digest(Digest::from(b))));
    assert_eq!(
        closes(&out),
        vec![(LinkId(1), "stamp too far in future".to_string())]
    );
    assert!(sent_beacons(&out).is_empty());
    assert_eq!(reachable(&n), vec![1]);
    let ev = created_event(&n.handle(
        t(100),
        Input::Inject {
            request: RequestId(1),
            op: InjectOp::Probe { value: 1 },
        },
    ));
    assert_eq!(ev.stamp.wall_ms, T0 + 100, "clock not pushed forward");
}

#[test]
fn beacon_stamp_at_future_bound_is_accepted() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let mut b = peer_beacon(2, 1, 0);
    b.hlc = stamp_of(2, T0 + 100 + MAX_FUTURE_SKEW_MS, 0);
    let out = n.handle(t(100), bytes(1, &Frame::Digest(Digest::from(b))));
    assert!(closes(&out).is_empty());
    assert_eq!(reachable(&n), vec![1, 2]);
}

#[test]
fn beacon_hlc_is_observed() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let mut b = peer_beacon(2, 1, 0);
    b.hlc = stamp_of(2, T0 + 30_000, 7);
    n.handle(t(100), bytes(1, &Frame::Digest(Digest::from(b.clone()))));
    let ev = created_event(&inject(&mut n, 1, InjectOp::Probe { value: 1 }));
    assert!(
        (ev.stamp.wall_ms, ev.stamp.counter) > (b.hlc.wall_ms, b.hlc.counter),
        "own stamp {:?} must follow observed beacon {:?}",
        ev.stamp,
        b.hlc
    );
}

#[test]
fn duplicate_beacon_does_not_refresh_reachability() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let b = peer_beacon(2, 1, 0);
    n.handle(t(100), bytes(1, &Frame::Digest(Digest::from(b.clone()))));
    n.handle(t(1_900), bytes(1, &Frame::Digest(Digest::from(b))));
    tick(&mut n, 2_101);
    assert_eq!(reachable(&n), vec![1]);
}

#[test]
fn reachable_set_includes_self() {
    let mut n = node(3, 4);
    assert_eq!(reachable(&n), vec![3]);
    tick(&mut n, 10_000);
    assert_eq!(reachable(&n), vec![3]);
}

#[test]
fn member_unreachable_after_timeout() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 1, 0)))),
    );
    assert_eq!(reachable(&n), vec![1, 2]);
    // The link stays up; only the absence of beacons matters. The bound is inclusive.
    tick(&mut n, 2_100);
    assert_eq!(reachable(&n), vec![1, 2]);
    tick(&mut n, 2_101);
    assert_eq!(reachable(&n), vec![1]);
    // A fresh beacon makes it reachable again.
    n.handle(
        t(2_200),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 2, 0)))),
    );
    assert_eq!(reachable(&n), vec![1, 2]);
}

#[test]
fn reachability_timeout_honours_config() {
    let mut n = node_with(1, 3, |c| c.reachability_timeout_ms = 300);
    establish(&mut n, 1, 2);
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 1, 0)))),
    );
    tick(&mut n, 400);
    assert_eq!(reachable(&n), vec![1, 2]);
    tick(&mut n, 401);
    assert_eq!(reachable(&n), vec![1]);
}

#[test]
fn reachability_uses_monotonic_time_not_wall() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 1, 0)))),
    );
    // The wall clock jumps far ahead; monotonic time barely moves.
    let jumped = Time {
        wall_ms: T0 + 1_000_000,
        mono_ns: 200 * MS,
    };
    n.handle(
        jumped,
        Input::TimerFired {
            timer: TimerId::Beacon,
        },
    );
    assert_eq!(reachable(&n), vec![1, 2]);
}

#[test]
fn restarted_member_is_reachable_only_through_new_incarnation() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(3, 1, 0)))),
    );
    assert_eq!(reachable(&n), vec![1, 3]);
    // Hub3 restarts: its new incarnation's Hello arrives over a fresh link.
    n.up_with_preamble(t(150), LinkId(5), ServerId(3));
    let hello = Hello {
        incarnation: Incarnation(200),
        ..peer_hello(3)
    };
    n.handle(t(150), bytes(5, &Frame::Hello(hello)));
    assert_eq!(
        reachable(&n),
        vec![1],
        "the old incarnation's beacon no longer counts"
    );
}

#[test]
fn beacon_ahead_of_contig_requests_missing_events() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let out = n.handle(
        t(100),
        bytes(2, &Frame::Digest(Digest::from(peer_beacon(2, 1, 3)))),
    );
    assert_eq!(replay_requests(&out), vec![(LinkId(2), rr(2, 1, 3))]);
    assert_eq!(gap_timers(&out), vec![(origin(2), 1_100 * MS)]);
    // The beacon is still forwarded.
    assert_eq!(
        sent_beacons(&out).keys().copied().collect::<Vec<_>>(),
        vec![LinkId(1)]
    );
    // A beacon that promises nothing new asks for nothing.
    n.handle(t(110), bytes(1, &Frame::Event(probe_event(3, 1, 1))));
    let out = n.handle(
        t(120),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(3, 1, 1)))),
    );
    assert!(replay_requests(&out).is_empty());
}

#[test]
fn beacon_rearms_want_left_unarmed_without_links() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    // A gap for hub3 is requested on link 1, which then goes down.
    n.handle(t(10), bytes(1, &Frame::Event(probe_event(3, 2, 2))));
    n.handle(t(20), Input::LinkDown { link: LinkId(1) });
    // The retry finds no link: nothing is sent and nothing re-arms the want.
    let out = gap_retry(&mut n, 1_010, 3);
    assert!(replay_requests(&out).is_empty());
    assert!(gap_timers(&out).is_empty());
    // A new link comes up; hub3's next beacon re-sends the request.
    establish(&mut n, 4, 2);
    let out = n.handle(
        t(1_500),
        bytes(4, &Frame::Digest(Digest::from(peer_beacon(3, 1, 2)))),
    );
    assert_eq!(replay_requests(&out), vec![(LinkId(4), rr(3, 1, 2))]);
}

#[test]
fn hello_votes_count_reachable_hubs() {
    // hub1 and hub3 are leaves; hub2 and hub4 are hubs.
    let mut n = node_with(1, 4, |c| {
        for m in &mut c.network.members {
            if m.id == ServerId(1) || m.id == ServerId(3) {
                m.role = Role::Leaf;
            }
        }
    });
    let hello_on = |n: &mut Node, link: u64, ms: u64| -> Hello {
        let out = n.up_with_preamble(t(ms), LinkId(link), ServerId(2));
        match &sent_frames(&out)[&LinkId(link)][0] {
            Frame::Hello(h) => h.clone(),
            other => panic!("expected Hello, got {other:?}"),
        }
    };
    let h = hello_on(&mut n, 1, 1);
    assert_eq!((h.votes, h.lowest_hub), (0, ServerId(u32::MAX)));
    n.handle(t(2), bytes(1, &Frame::Hello(peer_hello(2))));
    for s in [3, 4] {
        n.handle(
            t(10),
            bytes(1, &Frame::Digest(Digest::from(peer_beacon(s, 1, 0)))),
        );
    }
    let h = hello_on(&mut n, 2, 20);
    assert_eq!((h.votes, h.lowest_hub), (1, ServerId(4)));
    n.handle(
        t(30),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 1, 0)))),
    );
    let h = hello_on(&mut n, 3, 40);
    assert_eq!((h.votes, h.lowest_hub), (2, ServerId(2)));
    // After the timeout hub2 and hub4 no longer count.
    let h = hello_on(&mut n, 4, 2_100);
    assert_eq!((h.votes, h.lowest_hub), (0, ServerId(u32::MAX)));
}

#[test]
fn reachable_via_indirect_path() {
    // hub1 - hub2 - hub3: hub1 and hub3 have no direct link.
    let mut m = Mesh::new(3, &[(0, 1), (1, 2)]);
    m.run();
    m.tick_all(500);
    assert_eq!(m.reachable(0), vec![1, 2, 3]);
    assert_eq!(m.reachable(2), vec![1, 2, 3]);
    for n in &m.nodes {
        assert_eq!(n.snapshot().log_len, 0, "beacons are not logged");
    }
}

#[test]
fn beacons_keep_members_reachable_over_time() {
    let mut m = Mesh::new(3, &[(0, 1), (1, 2)]);
    m.run();
    for k in 1..=10 {
        m.tick_all(k * 500);
    }
    for i in 0..3 {
        assert_eq!(m.reachable(i), vec![1, 2, 3], "node {i}");
    }
}

#[test]
fn partition_splits_reachable_sets_and_heal_recovers() {
    // Ring hub1-hub2-hub3-hub4-hub1 plus the chord hub1-hub3.
    let mut m = Mesh::new(4, &[(0, 1), (1, 2), (2, 3), (3, 0), (0, 2)]);
    m.run();
    m.tick_all(500);
    for i in 0..4 {
        assert_eq!(m.reachable(i), vec![1, 2, 3, 4], "node {i} before");
    }
    // Partition {hub1, hub2} | {hub3, hub4}.
    m.block(1, 2);
    m.block(3, 0);
    m.block(0, 2);
    let mut ms = 500;
    for _ in 0..4 {
        ms += 500;
        m.tick_all(ms);
    }
    // 2,000 ms after the last cross beacon (heard at 500): still within the timeout.
    assert_eq!(m.reachable(0), vec![1, 2, 3, 4]);
    ms += 500;
    m.tick_all(ms);
    assert_eq!(m.reachable(0), vec![1, 2]);
    assert_eq!(m.reachable(1), vec![1, 2]);
    assert_eq!(m.reachable(2), vec![3, 4]);
    assert_eq!(m.reachable(3), vec![3, 4]);
    // Heal: the next beacon round crosses again.
    m.blocked.clear();
    ms += 500;
    m.tick_all(ms);
    for i in 0..4 {
        assert_eq!(m.reachable(i), vec![1, 2, 3, 4], "node {i} after heal");
    }
}

#[test]
fn beacons_flood_once_per_link_in_a_full_mesh() {
    let mut m = Mesh::new(4, &[(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)]);
    m.run();
    let out = tick(&mut m.nodes[0], 500);
    m.absorb(0, out);
    // Count hub1's beacon per receiving (node, link).
    let mut per_link: BTreeMap<(usize, LinkId), u32> = BTreeMap::new();
    while let Some((to, link, data)) = m.queue.pop_front() {
        let mut dec = FrameDecoder::new();
        dec.push(&data);
        while let Some(f) = dec.next_frame().expect("valid frame") {
            if let Frame::Digest(d) = f {
                for e in &d.entries {
                    assert_eq!(e.beacon.origin, origin(1));
                    *per_link.entry((to, link)).or_default() += 1;
                }
            }
        }
        let out = m.nodes[to].handle(t(500), Input::Bytes { link, data });
        m.absorb(to, out);
    }
    assert!(per_link.values().all(|&c| c == 1), "{per_link:?}");
    // hub1 sends on its 3 links; each other node forwards on its 2 other links on first receipt.
    assert_eq!(per_link.values().sum::<u32>(), 3 + 3 * 2);
}
