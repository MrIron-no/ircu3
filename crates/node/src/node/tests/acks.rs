//! Peer acks and confirmation, the link idle timeout, close() on links already gone,
//! lost-ack recovery, the Hello deadline, a peer not keeping up and flap damping.

use super::*;

// ---- Peer acks and confirmation ----

fn ack_timeout(n: &mut Node, ms: u64, seq: u64) -> Vec<Output> {
    n.handle(
        t(ms),
        Input::TimerFired {
            timer: TimerId::AckTimeout { seq },
        },
    )
}

#[test]
fn confirmed_only_after_peer_ack() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let out = inject(&mut n, 7, InjectOp::Probe { value: 1 });
    assert_eq!(finals(&out), vec![], "not confirmed at creation");
    let ev = created_event(&out);
    // Created, then the ack timer, then the flood.
    assert_eq!(
        out,
        vec![
            Output::Created {
                request: Some(RequestId(7)),
                origin: origin(1),
                seq: 1,
                event: ev.clone(),
            },
            Output::SetTimer {
                timer: TimerId::AckTimeout { seq: 1 },
                at_mono_ns: (10 + 2_000) * MS,
            },
            Output::Send {
                link: LinkId(1),
                data: Frame::Event(ev.clone()).encode(),
            },
            Output::StateChanged {
                inserted: vec![ev],
                full: false,
                in_order: true,
            },
        ]
    );
    let out = n.handle(t(20), bytes(1, &ack_frame(1, 1)));
    assert_eq!(
        out,
        vec![Output::Confirmed {
            request: Some(RequestId(7)),
            origin: origin(1),
            seq: 1,
        }]
    );
    // The timer firing after confirmation is a no-op.
    assert_eq!(ack_timeout(&mut n, 2_010, 1), vec![]);
    assert_eq!(n.snapshot().counters.confirm_timeouts, 0);
}

#[test]
fn isolated_node_times_out() {
    let mut n = node(1, 3);
    let out = inject(&mut n, 7, InjectOp::Probe { value: 42 });
    assert_eq!(finals(&out), vec![]);
    assert!(out.contains(&Output::SetTimer {
        timer: TimerId::AckTimeout { seq: 1 },
        at_mono_ns: 2_010 * MS,
    }));
    let out = ack_timeout(&mut n, 2_010, 1);
    assert_eq!(
        out,
        vec![Output::ConfirmTimeout {
            request: Some(RequestId(7)),
            origin: origin(1),
            seq: 1,
        }]
    );
    assert_eq!(n.snapshot().counters.confirm_timeouts, 1);
    // A repeated timer is reported once only.
    assert_eq!(ack_timeout(&mut n, 2_020, 1), vec![]);
    assert_eq!(n.snapshot().counters.confirm_timeouts, 1);
    // The event is not withdrawn.
    assert!(n.snapshot().state.probes.contains(&(origin(1), 42)));
}

#[test]
fn ack_timeout_honours_config() {
    let mut n = node_with(1, 3, |c| c.ack_timeout_ms = 300);
    let out = inject(&mut n, 1, InjectOp::Probe { value: 1 });
    assert!(out.contains(&Output::SetTimer {
        timer: TimerId::AckTimeout { seq: 1 },
        at_mono_ns: 310 * MS,
    }));
}

#[test]
fn ack_sent_once_per_event() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let e = probe_event(3, 1, 5);
    let out = n.handle(t(5), bytes(2, &Frame::Event(e.clone())));
    // The ack to the sender precedes the forward.
    assert_eq!(
        out,
        vec![
            Output::Send {
                link: LinkId(2),
                data: ack_frame(3, 1).encode(),
            },
            Output::Send {
                link: LinkId(1),
                data: Frame::Event(e.clone()).encode(),
            },
            Output::StateChanged {
                inserted: vec![e.clone()],
                full: false,
                in_order: true,
            },
        ]
    );
    // The same event via the other path: a duplicate, not acked.
    let out = n.handle(t(6), bytes(1, &Frame::Event(e.clone())));
    assert_eq!(out, vec![]);
}

#[test]
fn pending_events_not_acked_until_gap_fills() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let out = n.handle(t(5), bytes(1, &Frame::Event(probe_event(3, 2, 22))));
    assert_eq!(acks_sent(&out), vec![], "pending, not acked");
    let out = n.handle(t(5), bytes(1, &Frame::Event(probe_event(3, 3, 33))));
    assert_eq!(acks_sent(&out), vec![]);
    // seq 1 arrives on the other link: each released event is acked to the link it came on.
    let out = n.handle(t(6), bytes(2, &Frame::Event(probe_event(3, 1, 11))));
    let mut acks = acks_sent(&out);
    acks.sort_by_key(|&(_, _, seq)| seq);
    assert_eq!(
        acks,
        vec![
            (LinkId(2), origin(3), 1),
            (LinkId(1), origin(3), 2),
            (LinkId(1), origin(3), 3),
        ]
    );
}

#[test]
fn pending_event_dropped_by_full_buffer_is_acked_only_when_it_arrives_again() {
    let mut n = node_with(1, 3, |c| c.replay_buffer_max_events = 1);
    establish(&mut n, 1, 2);
    n.handle(t(5), bytes(1, &Frame::Event(probe_event(3, 2, 22))));
    // The pending buffer is full: seq 3 is dropped.
    n.handle(t(5), bytes(1, &Frame::Event(probe_event(3, 3, 33))));
    let out = n.handle(t(6), bytes(1, &Frame::Event(probe_event(3, 1, 11))));
    assert_eq!(
        acks_sent(&out),
        vec![(LinkId(1), origin(3), 1), (LinkId(1), origin(3), 2)]
    );
    let out = n.handle(t(7), bytes(1, &Frame::Event(probe_event(3, 3, 33))));
    assert_eq!(acks_sent(&out), vec![(LinkId(1), origin(3), 3)]);
}

#[test]
fn ack_after_timeout_yields_confirmed_exactly_once() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    inject(&mut n, 4, InjectOp::Probe { value: 1 });
    assert_eq!(
        finals(&ack_timeout(&mut n, 2_010, 1)),
        vec![(false, Some(RequestId(4)), origin(1), 1)]
    );
    let out = n.handle(t(2_100), bytes(1, &ack_frame(1, 1)));
    assert_eq!(finals(&out), vec![(true, Some(RequestId(4)), origin(1), 1)]);
    for link in [1, 2] {
        assert_eq!(n.handle(t(2_200), bytes(link, &ack_frame(1, 1))), vec![]);
    }
    assert_eq!(ack_timeout(&mut n, 2_300, 1), vec![]);
    assert_eq!(n.snapshot().counters.confirm_timeouts, 1);
}

#[test]
fn duplicate_acks_are_ignored() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    inject(&mut n, 1, InjectOp::Probe { value: 1 });
    inject(&mut n, 2, InjectOp::Probe { value: 2 });
    let out = n.handle(t(11), bytes(2, &ack_frame(1, 2)));
    assert_eq!(finals(&out), vec![(true, Some(RequestId(2)), origin(1), 2)]);
    // A second ack from the same or another peer changes nothing.
    assert_eq!(n.handle(t(12), bytes(2, &ack_frame(1, 2))), vec![]);
    assert_eq!(n.handle(t(12), bytes(1, &ack_frame(1, 2))), vec![]);
    // seq 1 is still outstanding.
    let out = n.handle(t(13), bytes(1, &ack_frame(1, 1)));
    assert_eq!(finals(&out), vec![(true, Some(RequestId(1)), origin(1), 1)]);
    assert_eq!(n.acks.outstanding(), 0);
}

#[test]
fn acks_for_unknown_forged_or_foreign_seqs_are_ignored() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    inject(&mut n, 1, InjectOp::Probe { value: 1 });
    let previous_incarnation = Frame::Ack(Ack {
        origin: OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        seq: 1,
    });
    for f in [
        // Never created.
        ack_frame(1, 2),
        ack_frame(1, u64::MAX),
        ack_frame(1, 0),
        // Not ours.
        ack_frame(2, 1),
        ack_frame(3, 1),
        previous_incarnation,
    ] {
        assert_eq!(n.handle(t(11), bytes(1, &f)), vec![], "{f:?}");
    }
    assert_eq!(n.snapshot().links.len(), 1, "the link stays open");
    assert_eq!(n.acks.outstanding(), 1, "seq 1 still awaits its ack");
    assert_eq!(
        finals(&n.handle(t(12), bytes(1, &ack_frame(1, 1)))),
        vec![(true, Some(RequestId(1)), origin(1), 1)]
    );
}

#[test]
fn ack_before_hello_closes_link() {
    let mut n = node(1, 3);
    n.up_with_preamble(t(1), LinkId(1), ServerId(2));
    let out = n.handle(t(2), bytes(1, &ack_frame(1, 1)));
    assert_eq!(closes(&out), vec![(LinkId(1), "expected hello".into())]);
}

#[test]
fn node_internal_event_tracked_without_request() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.now = t(10);
    n.create_event(Payload::Probe { value: 9 }, None, None);
    let out = std::mem::take(&mut n.out);
    assert!(matches!(
        out.first(),
        Some(Output::Created {
            request: None,
            seq: 1,
            ..
        })
    ));
    assert!(out.contains(&Output::SetTimer {
        timer: TimerId::AckTimeout { seq: 1 },
        at_mono_ns: 2_010 * MS,
    }));
    assert_eq!(finals(&out), vec![]);
    assert_eq!(
        finals(&ack_timeout(&mut n, 2_010, 1)),
        vec![(false, None, origin(1), 1)]
    );
    assert_eq!(
        finals(&n.handle(t(2_011), bytes(1, &ack_frame(1, 1)))),
        vec![(true, None, origin(1), 1)]
    );
}

#[test]
fn own_event_created_while_isolated_is_confirmed_by_the_relink_replay() {
    let mut n = node(1, 3);
    inject(&mut n, 1, InjectOp::Probe { value: 1 });
    ack_timeout(&mut n, 2_010, 1);
    let mut peer = node(2, 3);
    let hello1 = n.up_with_preamble(t(3_000), LinkId(1), ServerId(2));
    let hello2 = peer.up_with_preamble(t(3_000), LinkId(9), ServerId(1));
    // hub2's Hello reaches hub1, which replays seq 1.
    let mut replay = Vec::new();
    for i in deliver_on(&hello2, 1) {
        replay.extend(n.handle(t(3_001), i));
    }
    let mut back = Vec::new();
    for i in deliver_on(&hello1, 9)
        .into_iter()
        .chain(deliver_on(&replay, 9))
    {
        back.extend(peer.handle(t(3_002), i));
    }
    assert_eq!(acks_sent(&back), vec![(LinkId(9), origin(1), 1)]);
    let mut fin = Vec::new();
    for i in deliver_on(&back, 1) {
        fin.extend(n.handle(t(3_003), i));
    }
    assert_eq!(finals(&fin), vec![(true, Some(RequestId(1)), origin(1), 1)]);
}

#[test]
fn key_colliding_event_is_not_acked() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 3);
    establish(&mut n, 2, 2);
    let victim = probe_event(3, 1, 7);
    let squatter = Event {
        origin: origin(2),
        seq: 1,
        ..victim.clone()
    };
    n.log.insert(squatter);
    let out = n.handle(t(5), bytes(1, &Frame::Event(victim)));
    assert_eq!(acks_sent(&out), vec![]);
}

#[test]
fn events_released_after_their_link_closed_are_not_acked_to_it() {
    let mut n = node(1, 4);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    establish(&mut n, 3, 4);
    n.handle(t(5), bytes(2, &Frame::Event(stamped(2, 2, 22, T0 + 5, 1))));
    // seq 3 repeats seq 2's stamp and arrives on the same link.
    n.handle(t(5), bytes(2, &Frame::Event(stamped(2, 3, 33, T0 + 5, 1))));
    let out = n.handle(t(6), bytes(1, &Frame::Event(stamped(2, 1, 11, T0 + 5, 0))));
    assert_eq!(
        closes(&out),
        vec![(LinkId(2), "non-monotonic stamp".into())]
    );
    // seq 1 is acked to its link; seq 2's link is closed, so it is stored but not acked.
    assert_eq!(acks_sent(&out), vec![(LinkId(1), origin(2), 1)]);
    assert_eq!(n.snapshot().seq_vector.get(&origin(2)), Some(&2));
}

#[test]
fn confirmation_via_three_node_line_comes_from_direct_neighbour_only() {
    // hub1 - hub2 - hub3.
    let mut m = Mesh::new(3, &[(0, 1), (1, 2)]);
    m.run();
    let out = m.inject(0, 5, 1);
    assert_eq!(finals(&out), vec![]);
    m.run();
    assert_eq!(m.finals[0], vec![(true, Some(RequestId(5)), 1)]);
    // hub2 acked hub1; hub3 acked hub2 (which ignored it); nothing else.
    assert_eq!(m.acks[0], BTreeMap::from([((origin(1), 1), 1)]));
    assert_eq!(m.acks[1], BTreeMap::from([((origin(1), 1), 1)]));
    assert_eq!(m.acks[2], BTreeMap::new());
    assert_eq!(m.finals[1], vec![]);
    assert_eq!(m.finals[2], vec![]);
    // The ack timer later finds nothing to report.
    assert_eq!(ack_timeout(&mut m.nodes[0], 2_010, 1), vec![]);
}

#[test]
fn every_event_acked_once_per_receiver_in_a_full_mesh() {
    let mut m = Mesh::new(3, &[(0, 1), (1, 2), (0, 2)]);
    m.run();
    for i in 0..3 {
        m.inject(i, 1, i as u64);
    }
    m.run();
    m.assert_converged();
    for (i, f) in m.finals.iter().enumerate() {
        assert_eq!(f, &vec![(true, Some(RequestId(1)), 1)], "node {i}");
    }
    // Each of the 3 events is accepted once by each of the 2 other nodes: 6 acks in all.
    let total: u32 = m.acks.iter().flat_map(|a| a.values()).sum();
    assert_eq!(total, 6);
}

// ---- Ping timeout, probe dials ----

/// The peers this node asked a probe dial for in `out`.
fn probe_dials(out: &[Output]) -> Vec<u32> {
    out.iter()
        .filter_map(|o| match o {
            Output::ProbeDial { peer } => Some(peer.0),
            _ => None,
        })
        .collect()
}

/// A link that falls silent stays up until twice `ping_freq` without a byte ("Ping timeout", as IRCu's server
/// links); after twice the reachability timeout it gets probe dials instead, at growing intervals.
#[test]
fn a_silent_link_gets_probe_dials_and_closes_at_the_ping_timeout() {
    let mut n = node_with(1, 3, |c| c.ping_freq_ms = 10_000);
    // Established at 1 ms; the Hello at 1 ms is the last inbound frame.
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    // Exactly 2 × 2,000 ms of silence: not silent yet.
    let out = tick(&mut n, 4_001);
    assert_eq!(closes(&out), vec![]);
    assert_eq!(probe_dials(&out), Vec::<u32>::new());
    // Traffic on link 2 only.
    let mut beacon_no = 1;
    let mut talk = |n: &mut Node, ms: u64| {
        n.handle(
            t(ms),
            bytes(
                2,
                &Frame::Digest(Digest::from(peer_beacon(3, beacon_no, 0))),
            ),
        );
        beacon_no += 1;
    };
    talk(&mut n, 4_001);
    let out = tick(&mut n, 4_002);
    assert_eq!(closes(&out), vec![]);
    assert_eq!(probe_dials(&out), vec![2], "the first probe at once");
    // The next one 4 s later, then 8 s, then at most ping_freq (10 s) apart.
    let mut probes = Vec::new();
    let mut ms = 4_002;
    while ms < 19_502 {
        ms += 500;
        talk(&mut n, ms - 1);
        let out = tick(&mut n, ms);
        if !probe_dials(&out).is_empty() {
            probes.push(ms);
        }
        assert_eq!(closes(&out), vec![], "at {ms}");
    }
    assert_eq!(probes, vec![8_002, 16_002]);
    // 2 × 10,000 ms of silence: closed; the beacon goes out on the remaining link only.
    let out = tick(&mut n, 20_002);
    assert_eq!(closes(&out), vec![(LinkId(1), "Ping timeout".into())]);
    assert_eq!(
        sent_beacons(&out).keys().copied().collect::<Vec<_>>(),
        vec![LinkId(2)]
    );
    let snap = n.snapshot();
    assert_eq!(snap.links.len(), 1);
    assert_eq!(snap.links[0].link, LinkId(2));
    assert_eq!(snap.counters.probe_dials, 3);
}

#[test]
fn the_ping_timeout_follows_ping_freq() {
    let mut n = node_with(1, 3, |c| c.ping_freq_ms = 15_000);
    establish(&mut n, 1, 2);
    assert_eq!(closes(&tick(&mut n, 30_001)), vec![]);
    assert_eq!(
        closes(&tick(&mut n, 30_002)),
        vec![(LinkId(1), "Ping timeout".into())]
    );
}

#[test]
fn any_inbound_bytes_keep_a_link_alive() {
    let mut n = node_with(1, 3, |c| c.ping_freq_ms = 10_000);
    establish(&mut n, 1, 2);
    // A partial frame counts as traffic too.
    let data = Frame::Digest(Digest::from(peer_beacon(2, 1, 0))).encode();
    n.handle(
        t(3_000),
        Input::Bytes {
            link: LinkId(1),
            data: data[..2].to_vec(),
        },
    );
    assert_eq!(closes(&tick(&mut n, 23_000)), vec![]);
    assert_eq!(
        closes(&tick(&mut n, 23_001)),
        vec![(LinkId(1), "Ping timeout".into())]
    );
}

#[test]
fn silent_peer_link_is_closed_in_a_mesh() {
    let mut m = Mesh::new_with(2, &[(0, 1)], |c| c.ping_freq_ms = 10_000);
    m.run();
    m.allow_close = true;
    m.tick_all(500);
    assert_eq!(m.reachable(0), vec![1, 2]);
    // hub2 is killed behind a partition: no RST, nothing arrives, it never ticks again.
    m.block(0, 1);
    let mut ms = 500;
    while ms < 20_500 {
        ms += 500;
        m.now_ms = ms;
        let out = tick(&mut m.nodes[0], ms);
        m.absorb(0, out);
        m.run();
        assert_eq!(m.closed, vec![], "at {ms}");
    }
    // Last inbound at 500 ms: closed on the first tick more than 20,000 ms later.
    ms += 500;
    m.now_ms = ms;
    let out = tick(&mut m.nodes[0], ms);
    m.absorb(0, out);
    assert_eq!(m.closed, vec![(0, LinkId(0), "Ping timeout".to_string())]);
    assert!(m.nodes[0].snapshot().links.is_empty());
}

/// A probe dial's link (or any new link to the peer) supersedes the silent one: it is closed without counting as a
/// failure, so no flap damping follows.
#[test]
fn a_new_link_supersedes_a_silent_one() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    assert_eq!(probe_dials(&tick(&mut n, 4_002)), vec![2]);
    n.up_with_preamble(t(4_100), LinkId(3), ServerId(2));
    let out = n.handle(t(4_100), bytes(3, &Frame::Hello(peer_hello(2))));
    assert_eq!(
        closes(&out),
        vec![(LinkId(1), "superseded by a new link".into())]
    );
    let snap = n.snapshot();
    assert_eq!(snap.links.len(), 1);
    assert_eq!(snap.links[0].link, LinkId(3));
    assert_eq!(snap.counters.links_superseded, 1);
    assert!(n.flaps.is_empty(), "not a failure");
    // The new link talks: no more probes.
    assert_eq!(probe_dials(&tick(&mut n, 4_500)), Vec::<u32>::new());
}

/// A second link to a peer whose first one still talks (crossed dials, a quick redial) closes nothing.
#[test]
fn a_talking_link_is_not_superseded() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.handle(
        t(3_000),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 1, 0)))),
    );
    n.up_with_preamble(t(3_100), LinkId(3), ServerId(2));
    let out = n.handle(t(3_100), bytes(3, &Frame::Hello(peer_hello(2))));
    assert_eq!(closes(&out), vec![]);
    assert_eq!(n.snapshot().links.len(), 2);
}

#[test]
fn chatty_mesh_never_idles_out() {
    let mut m = Mesh::new(3, &[(0, 1), (1, 2), (0, 2)]);
    m.run();
    for k in 1..=40 {
        m.tick_all(k * 500);
    }
    for (i, n) in m.nodes.iter().enumerate() {
        assert_eq!(n.snapshot().links.len(), 2, "node {i}");
    }
}

// ---- close() is a no-op for links already gone ----

#[test]
fn several_key_collisions_from_one_link_close_it_once() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 3);
    establish(&mut n, 2, 2);
    for seq in 1..=3 {
        let victim = probe_event(3, seq, 70 + seq);
        let squatter = Event {
            origin: origin(2),
            seq,
            ..victim
        };
        n.log.insert(squatter);
    }
    // seq 2 and 3 wait for seq 1, then all three are released from link 1 together.
    n.handle(t(5), bytes(1, &Frame::Event(probe_event(3, 2, 72))));
    n.handle(t(5), bytes(1, &Frame::Event(probe_event(3, 3, 73))));
    let out = n.handle(t(6), bytes(1, &Frame::Event(probe_event(3, 1, 71))));
    assert_eq!(closes(&out), vec![(LinkId(1), "key collision".to_string())]);
    assert_eq!(n.snapshot().links.len(), 1);
}

#[test]
fn violation_then_key_collision_on_the_same_link_closes_it_once() {
    let mut n = node(1, 4);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    // From link 2: seq 2 (its key is taken) and seq 3 (repeats seq 2's stamp: a violation).
    let seq2 = stamped(2, 2, 22, T0 + 5, 1);
    n.log.insert(Event {
        origin: origin(3),
        seq: 2,
        ..seq2.clone()
    });
    n.handle(t(5), bytes(2, &Frame::Event(seq2)));
    n.handle(t(5), bytes(2, &Frame::Event(stamped(2, 3, 33, T0 + 5, 1))));
    let out = n.handle(t(6), bytes(1, &Frame::Event(stamped(2, 1, 11, T0 + 5, 0))));
    assert_eq!(
        closes(&out),
        vec![(LinkId(2), "non-monotonic stamp".to_string())]
    );
}

#[test]
fn close_of_unknown_link_is_a_noop() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.close(LinkId(9), "whatever".into());
    n.close(LinkId(1), "first".into());
    n.close(LinkId(1), "second".into());
    assert_eq!(
        closes(&std::mem::take(&mut n.out)),
        vec![(LinkId(1), "first".to_string())]
    );
}

// ---- Lost-ack recovery ----

#[test]
fn duplicate_from_the_events_origin_is_acked_again() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let e = probe_event(3, 1, 5);
    // hub2 forwards hub3's event first: the ack goes to hub2, never to hub3.
    let out = n.handle(t(5), bytes(1, &Frame::Event(e.clone())));
    assert_eq!(acks_sent(&out), vec![(LinkId(1), origin(3), 1)]);
    // hub3 itself sends it too (its Hello replay raced hub2's forward): ack it to hub3 so the
    // origin can confirm. Nothing is forwarded.
    let out = n.handle(t(6), bytes(2, &Frame::Event(e.clone())));
    assert_eq!(
        out,
        vec![Output::Send {
            link: LinkId(2),
            data: ack_frame(3, 1).encode(),
        }]
    );
    // From hub2 again: a plain duplicate.
    assert_eq!(n.handle(t(7), bytes(1, &Frame::Event(e))), vec![]);
    // An event of hub3 only waiting in the pending buffer is not held yet: not acked when hub3
    // repeats it.
    n.handle(t(8), bytes(2, &Frame::Event(probe_event(3, 3, 7))));
    let out = n.handle(t(9), bytes(2, &Frame::Event(probe_event(3, 3, 7))));
    assert_eq!(acks_sent(&out), vec![]);
    assert_eq!(n.counters.duplicates_dropped, 3);
}

#[test]
fn origin_confirms_through_the_reack_after_its_ack_went_elsewhere() {
    // hub1 creates an event while its link to hub2 is not yet established; hub2 gets it via
    // hub3 and acks hub3. hub2's Hello to hub1 was built before, so hub1 replays the event on
    // the new link, and hub2 re-acks it to hub1, which confirms.
    let mut h1 = node(1, 3);
    let mut h2 = node(2, 3);
    establish(&mut h1, 1, 3);
    let e = created_event(&inject(&mut h1, 1, InjectOp::Probe { value: 1 }));
    establish(&mut h2, 7, 3);
    h2.up_with_preamble(t(20), LinkId(8), ServerId(1));
    let hello2 = h2.hello();
    h2.handle(t(20), bytes(7, &Frame::Event(e)));
    h1.up_with_preamble(t(20), LinkId(2), ServerId(2));
    let replay = h1.handle(t(21), bytes(2, &Frame::Hello(hello2)));
    let mut back = h2.handle(t(22), bytes(8, &Frame::Hello(h1.hello())));
    for i in deliver_on(&replay, 8) {
        back.extend(h2.handle(t(22), i));
    }
    assert_eq!(acks_sent(&back), vec![(LinkId(8), origin(1), 1)]);
    let mut fin = Vec::new();
    for i in deliver_on(&back, 2) {
        fin.extend(h1.handle(t(23), i));
    }
    assert_eq!(finals(&fin), vec![(true, Some(RequestId(1)), origin(1), 1)]);
}

// ---- Hello deadline ----

#[test]
fn link_without_hello_is_closed_after_twice_reachability_timeout() {
    let mut n = node(1, 3);
    n.up_with_preamble(t(1), LinkId(1), ServerId(2));
    // Bytes that never complete a Hello do not extend the deadline.
    let data = Frame::Hello(peer_hello(2)).encode();
    n.handle(
        t(3_000),
        Input::Bytes {
            link: LinkId(1),
            data: data[..2].to_vec(),
        },
    );
    assert_eq!(closes(&tick(&mut n, 4_001)), vec![]);
    assert_eq!(
        closes(&tick(&mut n, 4_002)),
        vec![(LinkId(1), "hello timeout".into())]
    );
    assert!(n.snapshot().links.is_empty());
}

#[test]
fn hello_deadline_honours_reachability_config_and_spares_established_links() {
    let mut n = node_with(1, 3, |c| c.reachability_timeout_ms = 100);
    n.up_with_preamble(t(1), LinkId(1), ServerId(2));
    establish(&mut n, 2, 3);
    n.handle(
        t(150),
        bytes(2, &Frame::Digest(Digest::from(peer_beacon(3, 1, 0)))),
    );
    assert_eq!(closes(&tick(&mut n, 201)), vec![]);
    assert_eq!(
        closes(&tick(&mut n, 202)),
        vec![(LinkId(1), "hello timeout".into())]
    );
}

// ---- A peer not keeping up, flap damping ----

/// Feeds hub2's beacons on link 1 every 500 ms up to `until_ms`, each with the current HLC and the frontier
/// `frontier(ms)`, and ticks after each: the time and reason of the first close.
fn feed_frontiers(
    n: &mut Node,
    until_ms: u64,
    frontier: impl Fn(u64) -> u64,
) -> Option<(u64, String)> {
    let mut ms = 500;
    let mut beacon_no = 1;
    while ms <= until_ms {
        let mut b = peer_beacon(2, beacon_no, 0);
        b.hlc = stamp_of(2, T0 + ms, 0);
        b.frontier = stamp_of(2, T0 + frontier(ms), 0);
        n.handle(t(ms), bytes(1, &Frame::Digest(Digest::from(b))));
        if let Some((_, reason)) = closes(&tick(n, ms)).into_iter().next() {
            return Some((ms, reason));
        }
        beacon_no += 1;
        ms += 500;
    }
    None
}

/// A peer whose beacons keep arriving but whose frontier falls ever further behind this node's (it gets what it is
/// sent too slowly) is dropped once it has trailed by more than 4 reachability timeouts, 2 heartbeats and the settle
/// times (13 s at the defaults) for the settle times (4 s): kept, it
/// would hold W back everywhere for as long as it lasts.
#[test]
fn a_peer_falling_behind_is_dropped() {
    let mut n = node(1, 2);
    establish(&mut n, 1, 2);
    let closed = feed_frontiers(&mut n, 30_000, |_| 1_000);
    let (at, reason) = closed.expect("dropped");
    assert_eq!(reason, "peer not keeping up");
    // Behind by more than 13 s from about 15 s on (its frontier stuck at 1 s), then 4 s more.
    assert!((18_500..=20_000).contains(&at), "{at}");
}

/// A peer that trails by a round trip and a heartbeat, as any healthy one does, stays linked.
#[test]
fn a_peer_keeping_up_stays_linked() {
    let mut n = node(1, 2);
    establish(&mut n, 1, 2);
    assert_eq!(
        feed_frontiers(&mut n, 60_000, |ms| ms.saturating_sub(1_500)),
        None
    );
}

/// A link from `peer` comes up and says Hello (`hello`) at `at_ms`: whether it was closed as held down.
fn held_at_hello(n: &mut Node, at_ms: u64, link: u64, hello: Hello) -> bool {
    let peer = hello.server;
    let mut out = n.up_with_preamble(t(at_ms), LinkId(link), peer);
    out.extend(n.handle(t(at_ms), bytes(link, &Frame::Hello(hello))));
    closes(&out).iter().any(|(_, r)| r == "held down")
}

/// Flap damping: the first failing close ("Ping timeout") of a link to a peer holds nothing; the next ones within the
/// forget window hold the peer's links down for 30 s, then 60 s.
#[test]
fn a_link_that_keeps_failing_is_held_down_longer_each_time() {
    let mut n = node_with(1, 3, |c| c.ping_freq_ms = 10_000);
    establish(&mut n, 1, 2);
    assert_eq!(
        closes(&tick(&mut n, 20_002)),
        vec![(LinkId(1), "Ping timeout".into())]
    );
    let mut at = 20_100;
    let mut link = 3;
    for hold in [0, 30_000, 60_000] {
        if hold > 0 {
            assert!(
                held_at_hello(&mut n, at + hold - 1, link, peer_hello(2)),
                "held for {hold} ms"
            );
            link += 2;
        }
        at += hold;
        assert!(
            !held_at_hello(&mut n, at, link, peer_hello(2)),
            "taken after {hold} ms"
        );
        assert_eq!(
            closes(&tick(&mut n, at + 20_001)),
            vec![(LinkId(link), "Ping timeout".into())]
        );
        at += 20_001;
        link += 2;
    }
    assert_eq!(n.snapshot().counters.flap_holds, 3);
    // The third failing close holds hub2 down for 120 s; the snapshot reports it.
    let holds = n.snapshot().link_holds;
    assert_eq!(holds.len(), 1, "{holds:?}");
    assert_eq!(holds[0].peer, ServerId(2));
    assert_eq!(holds[0].cause, crate::io::HoldCause::Flapping);
    assert!(
        holds[0].remaining_ms > 110_000 && holds[0].remaining_ms <= 120_000,
        "{holds:?}"
    );
}

/// Flap damping is per incarnation: a peer that restarted since its links failed is taken at once, and its new
/// incarnation starts with a clean count, as IRCu accepts a restarted server's connection whatever its connect
/// frequency held back on this side.
#[test]
fn a_restarted_peer_is_not_held_down_for_its_old_incarnation() {
    let mut n = node_with(1, 3, |c| c.ping_freq_ms = 10_000);
    establish(&mut n, 1, 2);
    assert_eq!(
        closes(&tick(&mut n, 20_002)),
        vec![(LinkId(1), "Ping timeout".into())]
    );
    assert!(!held_at_hello(&mut n, 20_100, 3, peer_hello(2)));
    assert_eq!(
        closes(&tick(&mut n, 40_101)),
        vec![(LinkId(3), "Ping timeout".into())]
    );
    // Held down for 30 s now, for the same incarnation.
    assert!(held_at_hello(&mut n, 40_200, 5, peer_hello(2)));
    // The peer restarted: its new incarnation is taken, and its count starts afresh.
    let restarted = Hello {
        incarnation: Incarnation(peer_hello(2).incarnation.0 + 1_000),
        ..peer_hello(2)
    };
    assert!(!held_at_hello(&mut n, 40_300, 7, restarted.clone()));
    assert_eq!(
        closes(&tick(&mut n, 60_301)),
        vec![(LinkId(7), "Ping timeout".into())]
    );
    assert!(
        !held_at_hello(&mut n, 60_400, 9, restarted),
        "a first failure of the new incarnation holds nothing"
    );
    assert_eq!(n.snapshot().counters.flap_holds, 1);
}

/// An operator's `SQUIT` (`Input::LinkDrop`) holds the peer down whatever incarnation it comes back with: that hold
/// is the operator's, not flap damping's, and a link is refused as soon as it comes up.
#[test]
fn an_operator_hold_refuses_a_restarted_peer_too() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.handle(
        t(1_000),
        Input::LinkDrop {
            request: RequestId(1),
            peer: ServerId(2),
            hold_ms: 60_000,
        },
    );
    let out = n.up_with_preamble(t(2_000), LinkId(3), ServerId(2));
    assert!(closes(&out).iter().any(|(_, r)| r == "held down"));
}
