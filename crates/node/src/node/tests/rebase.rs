//! Readmit, stalls, divergence detection, the local history rebuild (rule R) and the dormant
//! snapshot adoption.

use super::*;
use ircu3_core::netconfig;

use crate::frame::{SnapshotChunk, SnapshotData, SnapshotRequest};

// ---- Helpers ----

fn readmit_event(by: u32, seq: u64, ms: u64, target: OriginId, from: u64, to: u64) -> Event {
    Event {
        payload: Payload::Readmit {
            origin: target,
            from_seq: from,
            to_seq: to,
        },
        ..event_at(by, seq, ms)
    }
}

/// `(origin, from_seq, to_seq)` of every Readmit this node created.
fn readmits_created(n: &Node) -> Vec<(OriginId, u64, u64)> {
    n.own
        .created
        .iter()
        .filter_map(|e| match e.payload {
            Payload::Readmit {
                origin,
                from_seq,
                to_seq,
            } => Some((origin, from_seq, to_seq)),
            _ => None,
        })
        .collect()
}

/// The placed events right after `r` in key order, up to the next event that is not from
/// `r`'s target.
fn placed_after(n: &Node, r: &Event) -> Vec<(OriginId, u64)> {
    let Payload::Readmit { origin: x, .. } = r.payload else {
        panic!("not a Readmit");
    };
    n.log
        .events_after(Stamp::ZERO)
        .iter()
        .skip_while(|e| e.id() != r.id())
        .skip(1)
        .take_while(|e| e.origin == x)
        .map(|e| e.id())
        .collect()
}

fn has_probe(n: &Node, s: u32, value: u64) -> bool {
    n.log.state().probes.contains(&(origin(s), value))
}

/// Snapshot requests sent, by link.
fn snapshot_requests(out: &[Output]) -> Vec<(LinkId, u64)> {
    sent_frames(out)
        .into_iter()
        .flat_map(|(link, frames)| {
            frames.into_iter().filter_map(move |f| match f {
                Frame::SnapshotRequest(r) => Some((link, r.request_id)),
                _ => None,
            })
        })
        .collect()
}

/// Snapshot chunks sent, by link.
fn snapshot_chunks(out: &[Output]) -> Vec<(LinkId, SnapshotChunk)> {
    sent_frames(out)
        .into_iter()
        .flat_map(|(link, frames)| {
            frames.into_iter().filter_map(move |f| match f {
                Frame::Snapshot(c) => Some((link, c)),
                _ => None,
            })
        })
        .collect()
}

fn snapshot_timeout(n: &mut Node, ms: u64) -> Vec<Output> {
    n.handle(
        t(ms),
        Input::TimerFired {
            timer: TimerId::SnapshotTimeout,
        },
    )
}

// ---- Readmit ----

/// hub1 of 3: hub2 excluded hub3 at cutoff 2; hub3's events 3..=5 arrived afterwards and are
/// unplaced.
fn hub1_with_unplaced_hub3() -> Node {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    feed_at(&mut n, 2, 3, &[10, 20]);
    n.handle(
        t(50),
        bytes(1, &Frame::Event(exclude_event(2, 1, 50, origin(3), 2))),
    );
    for seq in 3..=5 {
        n.handle(t(60), bytes(2, &Frame::Event(event_at(3, seq, 10 * seq))));
    }
    n
}

#[test]
fn excluded_origin_events_rebased_after_readmit() {
    let mut n = hub1_with_unplaced_hub3();
    let snap = n.snapshot();
    assert_eq!(snap.unplaced, BTreeMap::from([(origin(3), 3)]));
    assert!(has_probe(&n, 3, 2) && !has_probe(&n, 3, 3));
    // hub2 and hub3 are reachable; hub1 is the lowest reachable open member.
    n.handle(
        t(300),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_at(2, 1, 1, 300, 300))),
        ),
    );
    n.handle(
        t(300),
        bytes(
            2,
            &Frame::Digest(Digest::from(beacon_at(3, 1, 5, 300, 300))),
        ),
    );
    let out = tick(&mut n, 500);
    assert_eq!(readmits_created(&n), vec![(origin(3), 3, 5)]);
    let r = n.own.created.last().expect("readmit").clone();
    assert!(
        forwarded(&out)
            .values()
            .all(|v| v.contains(&(origin(1), r.seq))),
        "the Readmit is flooded"
    );
    let snap = n.snapshot();
    assert_eq!(snap.unplaced, BTreeMap::new());
    assert_eq!(snap.counters.readmits_applied, 1);
    for v in 3..=5 {
        assert!(has_probe(&n, 3, v), "probe {v}");
    }
    // Placed right after the Readmit, in seq order, at (R.stamp, seq).
    assert_eq!(placed_after(&n, &r), ids(3, 3..=5));
    // Nothing new: no second Readmit.
    n.handle(
        t(800),
        bytes(
            2,
            &Frame::Digest(Digest::from(beacon_at(3, 2, 5, 800, 800))),
        ),
    );
    tick(&mut n, 1_000);
    assert_eq!(readmits_created(&n).len(), 1);
    // hub3 creates one more: readmitted from the horizon at the next tick.
    n.handle(t(1_100), bytes(2, &Frame::Event(event_at(3, 6, 1_100))));
    assert_eq!(n.snapshot().unplaced, BTreeMap::from([(origin(3), 1)]));
    n.handle(
        t(1_200),
        bytes(
            2,
            &Frame::Digest(Digest::from(beacon_at(3, 3, 6, 1_200, 1_200))),
        ),
    );
    tick(&mut n, 1_500);
    assert_eq!(
        readmits_created(&n),
        vec![(origin(3), 3, 5), (origin(3), 6, 6)]
    );
    assert!(has_probe(&n, 3, 6));
}

#[test]
fn readmit_is_left_to_the_lowest_reachable_open_member() {
    // hub2 of 3 holds the same unplaced events, but hub1 is reachable: hub2 does not readmit.
    let mut n = node(2, 3);
    establish(&mut n, 1, 1);
    establish(&mut n, 2, 3);
    feed_at(&mut n, 2, 3, &[10, 20]);
    n.handle(
        t(50),
        bytes(1, &Frame::Event(exclude_event(1, 1, 50, origin(3), 1))),
    );
    assert_eq!(n.snapshot().unplaced, BTreeMap::from([(origin(3), 1)]));
    n.handle(
        t(300),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_at(1, 1, 1, 300, 300))),
        ),
    );
    n.handle(
        t(300),
        bytes(
            2,
            &Frame::Digest(Digest::from(beacon_at(3, 1, 2, 300, 300))),
        ),
    );
    tick(&mut n, 500);
    assert_eq!(readmits_created(&n), vec![]);
}

#[test]
fn excluded_node_emits_no_readmit() {
    let mut n = hub1_with_unplaced_hub3();
    // hub2 excludes hub1 too: hub1 emits no fences any more.
    n.handle(
        t(70),
        bytes(1, &Frame::Event(exclude_event(2, 2, 70, origin(1), 0))),
    );
    n.handle(
        t(300),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_at(2, 1, 2, 300, 300))),
        ),
    );
    n.handle(
        t(300),
        bytes(
            2,
            &Frame::Digest(Digest::from(beacon_at(3, 1, 5, 300, 300))),
        ),
    );
    tick(&mut n, 500);
    assert_eq!(readmits_created(&n), vec![]);
}

#[test]
fn readmit_waits_for_missing_events() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    feed_at(&mut n, 2, 3, &[10, 20, 30]);
    n.handle(
        t(50),
        bytes(1, &Frame::Event(exclude_event(2, 1, 50, origin(3), 2))),
    );
    // hub2 readmits 3..=5; we hold only 3.
    let out = n.handle(
        t(100),
        bytes(1, &Frame::Event(readmit_event(2, 2, 100, origin(3), 3, 5))),
    );
    assert!(n.snapshot().stalled);
    // The missing events are requested at once, on the lowest link.
    assert_eq!(replay_requests(&out), vec![(LinkId(1), rr(3, 4, 5))]);
    assert!(!has_probe(&n, 3, 3), "nothing past the Readmit is applied");
    // A later event of hub2 waits behind the stall too.
    n.handle(t(120), bytes(1, &Frame::Event(event_at(2, 3, 120))));
    assert!(!has_probe(&n, 2, 3));
    // The frontier stays below the Readmit while stalled.
    n.handle(
        t(300),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_at(2, 1, 3, 300, 300))),
        ),
    );
    n.handle(
        t(300),
        bytes(
            2,
            &Frame::Digest(Digest::from(beacon_at(3, 1, 3, 300, 300))),
        ),
    );
    tick(&mut n, 500);
    let f = n.snapshot().frontier.expect("frontier");
    assert!(f < stamp_of(2, T0 + 100, 0), "{f:?}");
    // The events arrive (keyed after the Readmit, whatever their own stamps): all applied.
    n.handle(t(600), bytes(2, &Frame::Event(event_at(3, 4, 40))));
    assert!(n.snapshot().stalled);
    n.handle(t(600), bytes(2, &Frame::Event(event_at(3, 5, 400))));
    let snap = n.snapshot();
    assert!(!snap.stalled);
    for v in 3..=5 {
        assert!(has_probe(&n, 3, v), "probe {v}");
    }
    assert!(has_probe(&n, 2, 3));
}

#[test]
fn stalled_readmit_want_is_reissued_each_tick() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    feed_at(&mut n, 2, 3, &[10, 20]);
    n.handle(
        t(50),
        bytes(1, &Frame::Event(exclude_event(2, 1, 50, origin(3), 2))),
    );
    n.handle(
        t(100),
        bytes(1, &Frame::Event(readmit_event(2, 2, 100, origin(3), 3, 4))),
    );
    // The link the want used goes away; the next tick re-sends the want on the other link.
    n.handle(t(200), Input::LinkDown { link: LinkId(1) });
    let out = tick(&mut n, 500);
    assert_eq!(replay_requests(&out), vec![(LinkId(2), rr(3, 3, 4))]);
}

#[test]
fn duplicate_readmit_noop() {
    // hub4 of 4 receives hub2's Readmit(hub3, 3..=5); a twin also receives hub1's duplicate
    // Readmit of the same range and a Readmit wholly below the horizon.
    let build = |dups: bool| {
        let mut n = node(4, 4);
        establish(&mut n, 1, 1);
        establish(&mut n, 2, 2);
        establish(&mut n, 3, 3);
        feed_at(&mut n, 3, 3, &[10, 20, 30, 40, 50]);
        n.handle(
            t(60),
            bytes(2, &Frame::Event(exclude_event(2, 1, 60, origin(3), 2))),
        );
        n.handle(
            t(100),
            bytes(2, &Frame::Event(readmit_event(2, 2, 100, origin(3), 3, 5))),
        );
        if dups {
            n.handle(
                t(110),
                bytes(1, &Frame::Event(readmit_event(1, 1, 110, origin(3), 3, 5))),
            );
            n.handle(
                t(120),
                bytes(1, &Frame::Event(readmit_event(1, 2, 120, origin(3), 3, 4))),
            );
        }
        n.handle(t(130), bytes(2, &Frame::Event(event_at(2, 3, 130))));
        n
    };
    let (one, three) = (build(false), build(true));
    assert_eq!(one.snapshot().state, three.snapshot().state);
    assert_eq!(one.snapshot().state_hash, three.snapshot().state_hash);
    assert_eq!(three.snapshot().unplaced, BTreeMap::new());
    assert!(!three.snapshot().stalled);
    // The duplicates did not move hub3's events: still keyed right after hub2's Readmit.
    let r = readmit_event(2, 2, 100, origin(3), 3, 5);
    assert_eq!(placed_after(&three, &r), ids(3, 3..=5));
}

#[test]
fn lagging_node_wants_events_below_a_foreign_cutoff() {
    // Design §7.4: hub2 excluded hub3 at cutoff 5; we hold hub3 only up to 2, so we want
    // 3..=5 (placed at their own stamps) as soon as the Exclude arrives.
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    feed_at(&mut n, 2, 3, &[100, 200]);
    let out = n.handle(
        t(2_900),
        bytes(1, &Frame::Event(exclude_event(2, 1, 1_000, origin(3), 5))),
    );
    assert_eq!(replay_requests(&out), vec![(LinkId(1), rr(3, 3, 5))]);
}

// ---- Snapshot transfer and adoption ----

/// hub2 of 3 with ready links to hub1 (link 1) and hub3 (link 2), adopting with a fetch to
/// hub1 in flight (request 1).
fn adopting_hub2() -> Node {
    let mut n = node(2, 3);
    establish(&mut n, 1, 1);
    establish(&mut n, 2, 3);
    n.enter_adopting(Some(ServerId(1)));
    assert_eq!(n.phase, Phase::Adopting);
    assert_eq!(snapshot_requests(&n.out), vec![(LinkId(1), 1)]);
    n.out.clear();
    n
}

/// `adopting_hub2`, but hub2 compacted hub1's events 1..=2 without archive: it cannot rebuild
/// its log from its own history.
fn adopting_hub2_with_pruned_history() -> Node {
    let mut n = node(2, 3);
    establish(&mut n, 1, 1);
    establish(&mut n, 2, 3);
    feed_at(&mut n, 1, 1, &[10, 20]);
    n.log.compact(event_at(1, 2, 20).stamp, false);
    assert!(!n.log.pruned().is_empty());
    n.enter_adopting(Some(ServerId(1)));
    n.out.clear();
    n
}

/// hub1's log: probes from hub1 and hub3, partly compacted.
fn provider_log() -> Log {
    let mut log = Log::new(State::new());
    for seq in 1..=6 {
        log.insert(event_at(1, seq, 10 * seq));
        log.insert(event_at(3, seq, 10 * seq + 5));
    }
    log.compact(event_at(1, 3, 30).stamp, true);
    log
}

fn chunks_for(log: &Log, request_id: u64) -> Vec<SnapshotChunk> {
    crate::rebase::build_snapshot(log, request_id, crate::frame::ProtocolVersion::CURRENT)
}

#[test]
fn snapshot_request_is_served_in_chunks_by_a_ready_node() {
    let mut n = node(1, 2);
    establish(&mut n, 1, 2);
    feed_at(&mut n, 1, 2, &[10, 20, 30]);
    let out = n.handle(
        t(100),
        bytes(
            1,
            &Frame::SnapshotRequest(SnapshotRequest {
                request_id: 7,
                blob: None,
            }),
        ),
    );
    let chunks = snapshot_chunks(&out);
    assert_eq!(chunks.len(), 1);
    let (link, c) = &chunks[0];
    assert_eq!(
        (*link, c.request_id, c.index, c.total),
        (LinkId(1), 7, 0, 1)
    );
    let data: SnapshotData = ircu3_core::encoding::decode(&c.data).expect("decode");
    assert_eq!(data.state_hash_at_end, n.log.hash());
    assert_eq!(data.events.len(), 3);
    assert_eq!(data.base_fences, n.log.base_fences());
}

#[test]
fn snapshot_over_one_mebibyte_is_chunked_and_adopted() {
    // hub1 holds hub3's 60,000 events (well over the 1 MiB frame cap once encoded).
    let mut a = node(1, 3);
    establish(&mut a, 7, 2);
    for seq in 1..=60_000u64 {
        let e = Event {
            payload: Payload::Probe {
                value: u64::MAX - seq,
            },
            ..event_at(3, seq, seq)
        };
        a.log.insert(e);
    }
    let mut b = node(2, 3);
    establish(&mut b, 1, 1);
    let out = {
        b.enter_adopting(Some(ServerId(1)));
        std::mem::take(&mut b.out)
    };
    let reqs = snapshot_requests(&out);
    assert_eq!(reqs, vec![(LinkId(1), 1)]);
    let out = a.handle(
        t(100),
        bytes(
            7,
            &Frame::SnapshotRequest(SnapshotRequest {
                request_id: 1,
                blob: None,
            }),
        ),
    );
    let sends: Vec<Vec<u8>> = out
        .iter()
        .filter_map(|o| match o {
            Output::Send { link, data } if *link == LinkId(7) => Some(data.clone()),
            _ => None,
        })
        .collect();
    assert!(sends.len() >= 2, "{} chunks", sends.len());
    for d in &sends {
        let len = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
        assert!(len <= crate::frame::MAX_FRAME_LEN);
    }
    for d in sends {
        b.handle(
            t(200),
            Input::Bytes {
                link: LinkId(1),
                data: d,
            },
        );
    }
    let snap = b.snapshot();
    assert_eq!(snap.phase, Phase::Ready);
    assert_eq!(snap.counters.snapshots_loaded, 1);
    assert_eq!(snap.counters.snapshot_mismatches, 0);
    assert_eq!(b.log.hash(), a.log.hash());
    assert_eq!(snap.seq_vector.get(&origin(3)), Some(&60_000));
}

#[test]
fn corrupted_snapshot_is_retried_from_another_peer() {
    let mut n = adopting_hub2();
    let good = provider_log();
    // hub1 answers with a snapshot whose end hash is wrong.
    let mut bad: SnapshotData =
        ircu3_core::encoding::decode(&chunks_for(&good, 1)[0].data).expect("decode");
    bad.state_hash_at_end[0] ^= 0xff;
    let chunk = SnapshotChunk {
        request_id: 1,
        index: 0,
        total: 1,
        data: ircu3_core::encoding::encode(&bad),
    };
    let out = n.handle(t(100), bytes(1, &Frame::Snapshot(chunk)));
    assert_eq!(n.snapshot().counters.snapshot_mismatches, 1);
    assert_eq!(n.phase, Phase::Adopting);
    // The next peer (hub3, link 2) is asked, with a new request id and timeout.
    assert_eq!(snapshot_requests(&out), vec![(LinkId(2), 2)]);
    assert!(out.iter().any(|o| matches!(
        o,
        Output::SetTimer {
            timer: TimerId::SnapshotTimeout,
            ..
        }
    )));
    // A late chunk of the abandoned request is ignored.
    for c in chunks_for(&good, 1) {
        n.handle(t(110), bytes(1, &Frame::Snapshot(c)));
    }
    assert_eq!(n.phase, Phase::Adopting);
    // hub3's good snapshot is adopted.
    for c in chunks_for(&good, 2) {
        n.handle(t(120), bytes(2, &Frame::Snapshot(c)));
    }
    let snap = n.snapshot();
    assert_eq!(snap.phase, Phase::Ready);
    assert_eq!(snap.counters.snapshots_loaded, 1);
    assert_eq!(snap.counters.snapshot_mismatches, 1);
    assert_eq!(n.log.hash(), good.hash());
    assert_eq!(
        snap.seq_vector,
        BTreeMap::from([(origin(1), 6), (origin(3), 6)])
    );
}

#[test]
fn out_of_order_chunk_is_a_mismatch() {
    let mut n = adopting_hub2();
    let c = SnapshotChunk {
        request_id: 1,
        index: 1,
        total: 2,
        data: vec![1],
    };
    let out = n.handle(t(100), bytes(1, &Frame::Snapshot(c)));
    assert_eq!(n.snapshot().counters.snapshot_mismatches, 1);
    assert_eq!(snapshot_requests(&out), vec![(LinkId(2), 2)]);
}

#[test]
fn snapshot_timeout_and_link_loss_move_to_the_next_peer() {
    let mut n = adopting_hub2_with_pruned_history();
    let out = snapshot_timeout(&mut n, 2_100);
    assert_eq!(snapshot_requests(&out), vec![(LinkId(2), 2)]);
    // hub3's link drops: everyone was tried, so the order starts over with hub1.
    let out = n.handle(t(2_200), Input::LinkDown { link: LinkId(2) });
    assert_eq!(snapshot_requests(&out), vec![(LinkId(1), 3)]);
    // A timer left over from no fetch is a no-op.
    n.handle(t(2_300), Input::LinkDown { link: LinkId(1) });
    assert_eq!(snapshot_timeout(&mut n, 5_000), vec![]);
    // A new ready peer: the fetch starts on its Hello; the next tick does not duplicate it.
    let out = establish_with(&mut n, 9, 3, BTreeMap::new());
    assert_eq!(snapshot_requests(&out), vec![(LinkId(9), 4)]);
    let out = tick(&mut n, 5_500);
    assert_eq!(snapshot_requests(&out), vec![]);
    assert_eq!(n.snapshot().counters.snapshot_mismatches, 0);
}

#[test]
fn with_every_peer_failed_adoption_starts_another_round() {
    // The zero-candidate local rebuild is gone (rule R rebuilds at the conflict itself): an
    // adopting node whose peers all failed asks them again, preferred peer first.
    let mut n = adopting_hub2();
    let out = snapshot_timeout(&mut n, 2_100);
    assert_eq!(snapshot_requests(&out), vec![(LinkId(2), 2)]);
    let out = snapshot_timeout(&mut n, 4_200);
    assert_eq!(snapshot_requests(&out), vec![(LinkId(1), 3)]);
    let snap = n.snapshot();
    assert_eq!(snap.phase, Phase::Adopting);
    assert_eq!(snap.counters.history_rebuilds, 0);
}

#[test]
fn counters_stay_cumulative_across_log_swaps() {
    let mut n = node(2, 3);
    establish(&mut n, 1, 1);
    feed_at(&mut n, 1, 1, &[10, 20, 30]);
    let applied = n.snapshot().counters.events_applied;
    assert_eq!(applied, 3);
    // A rebuild re-applies the 3 events on a fresh log.
    assert!(n.rebuild_from_history(None));
    let c = n.snapshot().counters;
    assert_eq!((c.history_rebuilds, c.events_applied), (1, 6));
}

// ---- Rule R: local rebuild from the full history ----

#[test]
fn base_conflict_rebuilds_locally_without_peer() {
    // hub1 folded hub3's events 1..=3 into its base; hub2's Exclude(hub3, cutoff 1) arrives,
    // which re-places hub3's 2..=3 (folded above the cutoff): BaseConflict. No peer is asked:
    // hub1 rebuilds from genesis over its full history and the Exclude, and stays Ready.
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    feed_at(&mut n, 2, 3, &[10, 20, 30]);
    n.log.compact(event_at(3, 3, 30).stamp, true);
    assert_eq!(n.log.base_frontier(), event_at(3, 3, 30).stamp);
    let x = exclude_event(2, 1, 50, origin(3), 1);
    let out = n.handle(t(60), bytes(1, &Frame::Event(x.clone())));
    let snap = n.snapshot();
    assert_eq!(snap.phase, Phase::Ready);
    assert_eq!(snap.counters.base_conflicts, 1);
    assert_eq!(snap.counters.history_rebuilds, 1);
    assert_eq!(
        (snap.counters.adoptions, snap.counters.snapshots_loaded),
        (0, 0)
    );
    assert_eq!(snap.base_frontier, Stamp::ZERO);
    assert_eq!(snapshot_requests(&out), vec![]);
    // The Exclude is held: acked to hub2 and forwarded to hub3.
    assert_eq!(acks_sent(&out), vec![(LinkId(1), origin(2), 1)]);
    assert_eq!(forwarded(&out), BTreeMap::from([(LinkId(2), ids(2, [1]))]));
    // The same pure function of the event set as a log built from scratch.
    let mut twin = Log::new(State::new());
    for e in [
        event_at(3, 1, 10),
        event_at(3, 2, 20),
        event_at(3, 3, 30),
        x,
    ] {
        twin.insert(e);
    }
    assert_eq!(n.log.hash(), twin.hash());
    assert_eq!(snap.unplaced, BTreeMap::from([(origin(3), 2)]));
    assert_eq!(snap.seq_vector.get(&origin(3)), Some(&3));
    assert_eq!(snap.pruned, BTreeMap::new());
    // Injections are still accepted.
    let out = inject(&mut n, 1, InjectOp::Probe { value: 1 });
    assert!(matches!(out.first(), Some(Output::Created { .. })));
}

#[test]
fn own_fence_conflict_rebuilds_then_reemits_next_tick() {
    // hub1's base folded hub2's Exclude(hub3) (hub2's seq 1). An own Exclude(hub2, cutoff 0)
    // would force that folded fence inert: the log rejects it. Nothing is created (seq not
    // consumed, nothing sent), and hub1 rebuilds from its full history (rule R), so the same
    // fence goes through when it is due again.
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let mut log = Log::new(State::new());
    log.insert(exclude_event(2, 1, 50, origin(3), 1));
    log.insert(event_at(3, 1, 10));
    log.compact(stamp_of(2, T0 + 60, 0), true);
    assert_eq!(log.base_fences_len(), 1);
    let twin = Log::from_snapshot(
        State::new(),
        Stamp::ZERO,
        BTreeMap::new(),
        Vec::new(),
        log.all_events(),
    )
    .expect("genesis load");
    n.log = log;
    let payload = Payload::Exclude {
        origin: origin(2),
        cutoff_seq: 0,
        votes: 2,
        lowest_hub: ServerId(1),
    };
    assert!(!n.create_event(payload.clone(), None, None));
    // Nothing created or sent (the fixture's log was swapped in without delivery, so the
    // rebuilt log's `want_missing` asks for hub3's events below the cutoff).
    assert_eq!(forwarded(&n.out), BTreeMap::new(), "nothing sent");
    assert!(!n.out.iter().any(|o| matches!(o, Output::Created { .. })));
    assert_eq!(n.own.next_seq, 1);
    assert_eq!(n.own.created, vec![]);
    let c = n.snapshot().counters;
    assert_eq!(
        (c.fences_withheld, c.events_created, c.history_rebuilds),
        (1, 0, 1)
    );
    assert_eq!(c.adoptions, 0);
    assert_eq!(n.phase, Phase::Ready);
    assert_eq!(n.log.base_frontier(), Stamp::ZERO);
    assert_eq!(n.log.hash(), twin.hash());
    // On the next tick the fence is emitted again: now it goes through, as seq 1.
    assert!(n.create_event(payload, None, None));
    assert_eq!(excludes_created(&n), vec![(origin(2), 0)]);
    assert_eq!(n.own.created[0].seq, 1);
    assert_eq!(n.snapshot().counters.fences_withheld, 1);
}

#[test]
fn snapshot_requests_are_served_once_per_link_per_timeout() {
    let mut n = node(1, 2);
    establish(&mut n, 1, 2);
    feed_at(&mut n, 1, 2, &[10, 20, 30]);
    let req = |id| {
        bytes(
            1,
            &Frame::SnapshotRequest(SnapshotRequest {
                request_id: id,
                blob: None,
            }),
        )
    };
    assert_eq!(snapshot_chunks(&n.handle(t(100), req(1))).len(), 1);
    // A repeat within the requester's timeout (2,000 ms) is dropped.
    assert_eq!(snapshot_chunks(&n.handle(t(1_000), req(2))), vec![]);
    assert_eq!(snapshot_chunks(&n.handle(t(2_100), req(3))).len(), 1);
}

/// hub1 joined from hub2's snapshot, which held hub3's Partition of {2,3}: hub1 judges it as hub2 did. A joiner
/// loading hub1's snapshot would judge it for its own server instead, so hub1 declines and the joiner asks another
/// peer. A joiner that comes back on the same link once every other peer failed it is served, so it is never stranded.
#[test]
fn a_node_judging_fences_for_its_provider_declines_a_snapshot_once() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let split = Event {
        payload: Payload::Partition {
            side: BTreeSet::from([ServerId(2), ServerId(3)]),
            cut: BTreeMap::from([(origin(3), 0)]),
        },
        ..event_at(3, 1, 10)
    };
    n.log = Log::from_snapshot_for(
        n.cfg.runnable_max_rules(),
        n.log.state().clone(),
        Stamp::ZERO,
        BTreeMap::new(),
        Vec::new(),
        vec![split],
        ServerId(1),
        Some(ServerId(2)),
    )
    .expect("loads");
    assert!(n.log.judges_for_provider());
    let req = |link, id| {
        bytes(
            link,
            &Frame::SnapshotRequest(SnapshotRequest {
                request_id: id,
                blob: None,
            }),
        )
    };
    assert_eq!(snapshot_chunks(&n.handle(t(100), req(1, 1))), vec![]);
    assert_eq!(snapshot_chunks(&n.handle(t(100), req(2, 1))), vec![]);
    // The requester on link 1 timed out on every other peer and asks again: served.
    assert_eq!(snapshot_chunks(&n.handle(t(2_200), req(1, 2))).len(), 1);
    // A later fetch is declined first again.
    assert_eq!(snapshot_chunks(&n.handle(t(4_400), req(1, 3))), vec![]);
}

#[test]
fn oversized_snapshot_is_rejected_at_its_first_chunk() {
    let mut n = adopting_hub2();
    n.cfg.max_snapshot_bytes = 1_000;
    let chunk = SnapshotChunk {
        request_id: 1,
        index: 0,
        total: u32::MAX,
        data: vec![0; 10],
    };
    let out = n.handle(t(100), bytes(1, &Frame::Snapshot(chunk)));
    assert_eq!(n.snapshot().counters.snapshot_mismatches, 1);
    assert_eq!(snapshot_requests(&out), vec![(LinkId(2), 2)]);
}

#[test]
fn adopting_node_refuses_injections_serves_nothing_and_vouches_for_nothing() {
    let mut n = adopting_hub2();
    let out = inject(&mut n, 5, InjectOp::Probe { value: 1 });
    assert_eq!(
        out,
        vec![Output::Refused {
            request: RequestId(5),
            reason: "not ready".into()
        }]
    );
    let out = n.handle(
        t(20),
        bytes(
            2,
            &Frame::SnapshotRequest(SnapshotRequest {
                request_id: 1,
                blob: None,
            }),
        ),
    );
    assert_eq!(snapshot_chunks(&out), vec![]);
    n.handle(
        t(300),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_at(1, 1, 0, 300, 300))),
        ),
    );
    n.handle(
        t(300),
        bytes(
            2,
            &Frame::Digest(Digest::from(beacon_at(3, 1, 0, 300, 300))),
        ),
    );
    let out = tick(&mut n, 500);
    let beacons = sent_beacons(&out);
    assert!(
        beacons
            .values()
            .flatten()
            .all(|b| b.frontier == Stamp::ZERO)
    );
    assert_eq!(n.snapshot().frontier, None);
    assert!(!n.snapshot().ready);
    // Events are still relayed and acked meanwhile.
    let out = n.handle(t(600), bytes(1, &Frame::Event(event_at(1, 1, 600))));
    assert_eq!(forwarded(&out), BTreeMap::from([(LinkId(2), ids(1, [1]))]));
}

const SECRET: [u8; 32] = [7; 32];
const OTHER: [u8; 32] = [9; 32];

/// `adopting_hub2` with `SECRET`'s public key pinned as the network admin key.
fn adopting_pinned_hub2() -> Node {
    let mut n = node_with(2, 3, |c| c.admin_key = Some(netconfig::public_key(&SECRET)));
    establish(&mut n, 1, 1);
    establish(&mut n, 2, 3);
    n.enter_adopting(Some(ServerId(1)));
    n.out.clear();
    n
}

/// A one-chunk snapshot for request 1 of a bare `base` whose end hash matches.
fn forged_snapshot(base: State) -> SnapshotChunk {
    let data = SnapshotData {
        state_hash_at_end: base.hash(),
        base,
        base_frontier: Stamp::ZERO,
        base_seq_vector: BTreeMap::new(),
        base_fences: Vec::new(),
        events: Vec::new(),
        blobs: Vec::new(),
    };
    SnapshotChunk {
        request_id: 1,
        index: 0,
        total: 1,
        data: ircu3_core::encoding::encode(&data),
    }
}

/// The audit's probe (C1): a peer's snapshot whose base carries the victim's pinned admin key
/// at version `u64::MAX - 1` with attacker members, unsigned, must not be adopted: not with no
/// chain, not with an unsigned chain, and not with a validly signed chain rooted at another
/// key.
#[test]
fn forged_snapshot_with_unsigned_network_config_is_not_adopted() {
    let pinned = netconfig::public_key(&SECRET);
    let mut forged = network(3).to_net_config(u64::MAX - 1, pinned);
    for m in &mut forged.members {
        m.cert_sha256 = vec!["e".repeat(64)];
    }
    let genesis = State::genesis(Some(pinned));
    let no_chain = State {
        network: Some(forged.clone()),
        ..genesis.clone()
    };
    let unsigned_chain = State {
        network_chain: netconfig::linear_chain(vec![netconfig::SignedNetConfig {
            config: forged.clone(),
            signature: Vec::new(),
            votes: 3,
        }]),
        ..no_chain.clone()
    };
    let other_root = {
        let rogue = network(3).to_net_config(1, netconfig::public_key(&OTHER));
        State {
            network: Some(rogue.clone()),
            network_chain: netconfig::linear_chain(vec![netconfig::SignedNetConfig {
                signature: rogue.sign(&OTHER),
                config: rogue,
                votes: 0,
            }]),
            ..genesis.clone()
        }
    };
    for (i, base) in [no_chain, unsigned_chain, other_root]
        .into_iter()
        .enumerate()
    {
        let mut n = adopting_pinned_hub2();
        let out = n.handle(t(100), bytes(1, &Frame::Snapshot(forged_snapshot(base))));
        let snap = n.snapshot();
        assert_eq!(snap.counters.snapshot_mismatches, 1, "case {i}");
        assert_eq!(snap.counters.snapshots_loaded, 0, "case {i}");
        assert_eq!(n.phase, Phase::Adopting, "case {i}");
        assert_eq!(n.state().network, None, "case {i}");
        assert_eq!(n.network(), &network(3), "case {i}");
        assert!(n.halted.is_none(), "case {i}");
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::NetworkChanged { .. })),
            "case {i}"
        );
        // The next peer is asked instead.
        assert_eq!(snapshot_requests(&out), vec![(LinkId(2), 2)], "case {i}");
    }
}

/// The admin's chain `[v1, v2]` plus a version-1 root self-signed by a member's own key (`OTHER`; its name ground so
/// that it sorts after the admin's root, which stays first) and a `Merged` entry over v2 and that root which makes the
/// foreign root the stronger tip (its config gives the attacker's server most votes and adds a member of its choice).
/// Returns the chain in canonical order and the foreign config it would put into effect.
fn foreign_root_merged_in() -> (Vec<netconfig::ChainEntry>, netconfig::NetConfig) {
    use netconfig::{ChainEntry, MergeParent, SignedNetConfig};
    let entry = |c: &netconfig::NetConfig, secret: &[u8; 32], parent: Option<&ChainEntry>| {
        ChainEntry::Signed {
            parent: parent.map(ChainEntry::id),
            signed: SignedNetConfig {
                signature: c.sign(secret),
                config: c.clone(),
                votes: 2,
            },
            quorum: None,
        }
    };
    let pinned = netconfig::public_key(&SECRET);
    let v1 = entry(&network(3).to_net_config(1, pinned), &SECRET, None);
    let v2 = entry(&network(3).to_net_config(2, pinned), &SECRET, Some(&v1));
    let mut rogue = network(4).to_net_config(1, netconfig::public_key(&OTHER));
    rogue.members[2].votes = 60_000;
    let (foreign, rogue) = (0u32..)
        .map(|n| {
            let mut c = rogue.clone();
            c.name = format!("testnet{n}");
            (entry(&c, &OTHER, None), c)
        })
        .find(|(e, _)| e.id() > v1.id())
        .expect("a name that sorts after v1");
    let mut parents = vec![
        MergeParent {
            tip: v2.id(),
            side: BTreeSet::from([ServerId(1)]),
        },
        MergeParent {
            tip: foreign.id(),
            side: BTreeSet::from([ServerId(3)]),
        },
    ];
    parents.sort_by_key(|p| p.tip);
    let mut chain = vec![
        v1,
        foreign,
        v2,
        ChainEntry::Merged {
            parents,
            version: 3,
        },
    ];
    chain.sort_by_key(|e| (e.version(), e.id()));
    (
        chain,
        netconfig::NetConfig {
            version: 3,
            ..rogue
        },
    )
}

/// Finding 1, at snapshot adoption: a member serves a snapshot whose base carries this
/// network's genesis root and a chain whose first root is the admin's, with a foreign root merged in that takes the
/// config over. Checking the first root only let it through (the node adopted the attacker's config, admin key
/// included); every root is checked now and the snapshot is a mismatch, nothing adopted, no halt.
#[test]
fn forged_snapshot_with_a_foreign_root_merged_in_is_not_adopted() {
    let pinned = netconfig::public_key(&SECRET);
    let (chain, rogue) = foreign_root_merged_in();
    assert_eq!(
        chain[0].signed_config().map(|c| c.admin_key),
        Some(pinned),
        "the first root is the admin's"
    );
    let mut base = State::genesis(Some(pinned));
    base.network = Some(rogue.clone());
    base.network_chain = chain;
    let mut n = adopting_pinned_hub2();
    let out = n.handle(t(100), bytes(1, &Frame::Snapshot(forged_snapshot(base))));
    let snap = n.snapshot();
    assert_ne!(n.state().network, Some(rogue));
    assert_eq!(snap.counters.snapshot_mismatches, 1);
    assert_eq!(snap.counters.snapshots_loaded, 0);
    assert_eq!(n.phase, Phase::Adopting);
    assert_eq!(n.state().network, None);
    assert_eq!(n.network(), &network(3));
    assert!(n.halted.is_none());
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::NetworkChanged { .. }))
    );
    assert_eq!(snapshot_requests(&out), vec![(LinkId(2), 2)]);
}

/// hub1's compacted log from `SECRET`'s genesis: a probe, then `network(3)` signed by `SECRET`
/// at each of `versions` (each later one with 2 votes).
fn provider_at(versions: &[u64]) -> Log {
    let mut provider = Log::new(State::genesis(Some(netconfig::public_key(&SECRET))));
    provider.insert(event_at(1, 1, 10));
    let mut seq = 1;
    for &v in versions {
        seq += 1;
        let config = network(3).to_net_config(v, netconfig::public_key(&SECRET));
        provider.insert(Event {
            payload: Payload::NetworkConfig {
                signature: config.sign(&SECRET),
                config,
                votes: if v == 1 { 0 } else { 2 },
            },
            ..event_at(1, seq, 10 * seq)
        });
    }
    provider.compact(event_at(1, seq, 10 * seq).stamp, true);
    provider
}

/// M3: a snapshot whose genesis `admin_root` is not this node's pinned key comes from a network
/// with another genesis; not adopted (`snapshot_mismatches`), even with no config at all.
#[test]
fn snapshot_of_another_genesis_root_is_not_adopted() {
    let mut provider = Log::new(State::genesis(Some(netconfig::public_key(&OTHER))));
    provider.insert(event_at(1, 1, 10));
    let mut n = adopting_pinned_hub2();
    for c in chunks_for(&provider, 1) {
        n.handle(t(100), bytes(1, &Frame::Snapshot(c)));
    }
    let snap = n.snapshot();
    assert_eq!(snap.counters.snapshot_mismatches, 1);
    assert_eq!(snap.counters.snapshots_loaded, 0);
    assert_eq!(n.phase, Phase::Adopting);
}

/// L1: a snapshot whose network config version is below the one this node holds is not
/// adopted (`snapshot_mismatches`); the config never goes back through adoption.
#[test]
fn snapshot_with_a_lower_network_version_is_not_adopted() {
    let mut n = adopting_pinned_hub2();
    for c in chunks_for(&provider_at(&[1, 2]), 1) {
        n.handle(t(100), bytes(1, &Frame::Snapshot(c)));
    }
    assert_eq!(n.phase, Phase::Ready);
    let v2 = network(3).to_net_config(2, netconfig::public_key(&SECRET));
    assert_eq!(n.state().network, Some(v2.clone()));
    n.enter_adopting(Some(ServerId(1)));
    let request_id = n.rebase.begin(LinkId(1), ServerId(1)).request_id;
    for c in chunks_for(&provider_at(&[1]), request_id) {
        n.handle(t(200), bytes(1, &Frame::Snapshot(c)));
    }
    let snap = n.snapshot();
    assert_eq!(snap.counters.snapshot_mismatches, 1);
    assert_eq!(snap.counters.snapshots_loaded, 1);
    assert_eq!(n.phase, Phase::Adopting);
    assert_eq!(n.state().network, Some(v2));
}

/// A node joining by snapshot holds no config of the network yet: its log is what it received over a history the
/// peers pruned, where a config may have applied without the `Partition` that kept it from applying on the network.
/// A ready peer's snapshot with a lower config version is taken (no `snapshot_mismatches`), and the node's own
/// received events are re-entered on top of it as usual.
#[test]
fn a_snapshot_join_is_not_refused_as_a_config_rollback() {
    let mut n = adopting_pinned_hub2();
    for c in chunks_for(&provider_at(&[1, 2]), 1) {
        n.handle(t(100), bytes(1, &Frame::Snapshot(c)));
    }
    assert_eq!(n.phase, Phase::Ready);
    assert_eq!(n.state().network.as_ref().map(|c| c.version), Some(2));
    // Joining by snapshot, with config 2 in its log, from a peer whose state holds config 1 only.
    n.phase = Phase::Joining;
    n.snapshot_join = true;
    let request_id = n.rebase.begin(LinkId(1), ServerId(1)).request_id;
    for c in chunks_for(&provider_at(&[1]), request_id) {
        n.handle(t(200), bytes(1, &Frame::Snapshot(c)));
    }
    let snap = n.snapshot();
    assert_eq!(snap.counters.snapshot_mismatches, 0);
    assert_eq!(snap.counters.snapshot_joins, 1);
    assert_eq!(n.phase, Phase::Ready);
}

/// A snapshot whose config chain is rooted at the pinned key and verifies is adopted.
#[test]
fn snapshot_with_a_pinned_verified_chain_is_adopted() {
    let config = network(3).to_net_config(1, netconfig::public_key(&SECRET));
    let provider = provider_at(&[1]);
    assert_eq!(provider.base_state().network, Some(config.clone()));
    let mut n = adopting_pinned_hub2();
    for c in chunks_for(&provider, 1) {
        n.handle(t(100), bytes(1, &Frame::Snapshot(c)));
    }
    assert_eq!(n.phase, Phase::Ready);
    assert_eq!(n.snapshot().counters.snapshots_loaded, 1);
    assert_eq!(n.state().network, Some(config.clone()));
    assert_eq!(n.network(), &NetworkConfig::from(&config));
    assert!(n.halted.is_none());
}

#[test]
fn adoption_reenters_own_events_and_keeps_them_unplaced_until_readmitted() {
    // hub2 created 3 probes; the adopted log (hub1's) excluded hub2 at cutoff 1.
    let mut n = adopting_hub2();
    n.phase = Phase::Ready;
    for v in 1..=3 {
        inject(&mut n, v, InjectOp::Probe { value: v });
    }
    let own: Vec<Event> = n.own.created.clone();
    n.enter_adopting(Some(ServerId(1)));
    let mut winner = Log::new(State::new());
    winner.insert(event_at(1, 1, 5));
    winner.insert(own[0].clone());
    winner.insert(exclude_event(1, 2, 6, origin(2), 1));
    let request_id = n.rebase.begin(LinkId(1), ServerId(1)).request_id;
    for c in chunks_for(&winner, request_id) {
        n.handle(t(200), bytes(1, &Frame::Snapshot(c)));
    }
    let snap = n.snapshot();
    assert_eq!(snap.phase, Phase::Ready);
    assert_eq!(snap.unplaced, BTreeMap::from([(origin(2), 2)]));
    assert_eq!(snap.seq_vector.get(&origin(2)), Some(&3));
    assert!(n.log.state().excluded.contains_key(&origin(2)));
    // Injections are accepted again, and our origin stays excluded: unplaced.
    inject(&mut n, 9, InjectOp::Probe { value: 9 });
    assert_eq!(n.snapshot().unplaced, BTreeMap::from([(origin(2), 3)]));
}
