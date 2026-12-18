//! Joining after a restart and restart detection ("Restart / join").

use super::*;

// ---- Helpers ----

/// A freshly started hub`id` of `members`, still Joining (its `JoinGrace` has not fired).
fn joining(id: u32, members: u32) -> Node {
    let cfg = NodeConfig::with_defaults(&format!("hub{id}"), ServerId(id), network(members));
    let n = Node::new(cfg, Incarnation(100 + u64::from(id)), t(0)).0;
    assert_eq!(n.phase, Phase::Joining);
    n
}

fn join_grace(n: &mut Node, ms: u64) -> Vec<Output> {
    n.handle(
        t(ms),
        Input::TimerFired {
            timer: TimerId::JoinGrace,
        },
    )
}

/// LinkUp to `peer` on `link`, then `hello` from it; returns the outputs of the Hello.
fn hello_from(n: &mut Node, link: u64, hello: Hello) -> Vec<Output> {
    n.up_with_preamble(t(30), LinkId(link), hello.server);
    n.handle(t(30), bytes(link, &Frame::Hello(hello)))
}

/// hub`s`'s Hello, ready or not, holding `seq_vector`.
fn hello_of(s: u32, ready: bool, seq_vector: BTreeMap<OriginId, u64>) -> Hello {
    Hello {
        ready,
        seq_vector,
        ..peer_hello(s)
    }
}

/// Every Hello sent, by link.
fn hellos_sent(out: &[Output]) -> BTreeMap<LinkId, Vec<Hello>> {
    sent_frames(out)
        .into_iter()
        .filter_map(|(link, frames)| {
            let hs: Vec<Hello> = frames
                .into_iter()
                .filter_map(|f| match f {
                    Frame::Hello(h) => Some(h),
                    _ => None,
                })
                .collect();
            (!hs.is_empty()).then_some((link, hs))
        })
        .collect()
}

fn refused(out: &[Output]) -> bool {
    matches!(out.first(), Some(Output::Refused { reason, .. }) if reason == "not ready")
}

/// hub`s`'s incarnation `inc` origin.
fn origin_inc(s: u32, inc: u64) -> OriginId {
    OriginId {
        server: ServerId(s),
        incarnation: Incarnation(inc),
    }
}

/// hub`s`'s `UserConnect` of session `sid(n)` as its event `seq`, at `T0 + ms`.
fn user_connect(s: u32, seq: u64, ms: u64, n: u8, nick: &str) -> Event {
    Event {
        session: Some((sid(n), Generation(0))),
        payload: Payload::UserConnect {
            session: sid(n),
            nick: nick.into(),
            ident: "u".into(),
            host: "h".into(),
        },
        ..event_at(s, seq, ms)
    }
}

/// A beacon from hub`s`'s incarnation `inc`.
fn beacon_of(s: u32, inc: u64, beacon_no: u64, last_seq: u64, ms: u64) -> Beacon {
    let hlc = Stamp {
        wall_ms: T0 + ms,
        counter: 0,
        server: ServerId(s),
        incarnation: Incarnation(inc),
    };
    Beacon {
        origin: origin_inc(s, inc),
        beacon_no,
        last_seq,
        hlc,
        frontier: hlc,
        max_rules_version: 2,
        view: BTreeMap::new(),
        branch: None,
        offer: None,
        held: Vec::new(),
    }
}

/// Every `ServerRestarted` this node created, as `(server, old_incarnation)`.
/// `event_at(s, seq, ms)` of hub`s`'s incarnation `inc`.
fn event_of_inc(s: u32, inc: u64, seq: u64, ms: u64) -> Event {
    let e = event_at(s, seq, ms);
    Event {
        origin: origin_inc(s, inc),
        stamp: Stamp {
            incarnation: Incarnation(inc),
            ..e.stamp
        },
        ..e
    }
}

fn restarts_created(n: &Node) -> Vec<(ServerId, Incarnation)> {
    n.own
        .created
        .iter()
        .filter_map(|e| match e.payload {
            Payload::ServerRestarted {
                server,
                old_incarnation,
            } => Some((server, old_incarnation)),
            _ => None,
        })
        .collect()
}

// ---- Joining ----

#[test]
fn inject_refused_until_ready() {
    let mut n = joining(1, 2);
    assert!(refused(&inject(&mut n, 1, InjectOp::Probe { value: 1 })));
    assert!(!n.snapshot().ready);
    assert!(join_grace(&mut n, 2_000).is_empty());
    assert_eq!(n.phase, Phase::Ready);
    let out = inject(&mut n, 2, InjectOp::Probe { value: 2 });
    assert_eq!(
        created_event(&out).seq,
        1,
        "nothing was consumed while joining"
    );
}

#[test]
fn joining_node_creates_no_internal_events_and_vouches_for_nothing() {
    // Joining: no Exclude, Readmit, restart events or compaction; Hello says not ready and
    // the beacon frontier is ZERO.
    let mut n = joining(1, 3);
    let out = hello_from(&mut n, 1, hello_of(2, false, BTreeMap::new()));
    assert_eq!(
        hellos_sent(&out),
        BTreeMap::new(),
        "only the LinkUp Hello so far"
    );
    // hub2 holds events of a dead incarnation of hub3.
    n.handle(t(40), bytes(1, &Frame::Event(event_at(3, 1, 10))));
    n.handle(
        t(50),
        bytes(1, &Frame::Digest(Digest::from(beacon_of(3, 900, 1, 0, 50)))),
    );
    let out = tick(&mut n, 500);
    assert!(n.own.created.is_empty());
    assert!(
        sent_beacons(&out)
            .values()
            .flatten()
            .all(|b| b.frontier == Stamp::ZERO)
    );
    assert_eq!(n.snapshot().counters.compactions, 0);
    let out = n.up_with_preamble(t(600), LinkId(2), ServerId(3));
    assert!(hellos_sent(&out)[&LinkId(2)].iter().all(|h| !h.ready));
}

#[test]
fn genesis_after_grace_without_ready_peer() {
    let mut n = joining(1, 3);
    hello_from(&mut n, 1, hello_of(2, false, BTreeMap::new()));
    // A link whose Hello has not arrived yet also gets the fresh Hello (after the first).
    n.up_with_preamble(t(40), LinkId(2), ServerId(3));
    let out = join_grace(&mut n, 2_000);
    assert_eq!(n.phase, Phase::Ready);
    assert_eq!(n.log.base_frontier(), Stamp::ZERO);
    assert_eq!(n.log.uncompacted_len(), 0, "genesis");
    let hellos = hellos_sent(&out);
    assert_eq!(
        hellos.keys().copied().collect::<Vec<_>>(),
        vec![LinkId(1), LinkId(2)]
    );
    assert!(hellos.values().flatten().all(|h| h.ready));
    // A second JoinGrace (or one fired late) changes nothing.
    assert!(join_grace(&mut n, 2_100).is_empty());
}

#[test]
fn join_waits_after_grace_once_a_ready_peer_was_seen() {
    let mut n = joining(1, 2);
    let out = hello_from(
        &mut n,
        1,
        hello_of(2, true, BTreeMap::from([(origin(2), 2)])),
    );
    assert_eq!(replay_requests(&out), vec![(LinkId(1), rr(2, 1, 2))]);
    assert_eq!(n.phase, Phase::Joining);
    // The grace ends, but a ready peer was seen: keep waiting for its events.
    assert!(join_grace(&mut n, 2_000).is_empty());
    assert_eq!(n.phase, Phase::Joining);
    assert!(refused(&inject(&mut n, 1, InjectOp::Probe { value: 1 })));
    n.handle(t(2_100), bytes(1, &Frame::Event(event_at(2, 1, 10))));
    assert_eq!(n.phase, Phase::Joining);
    let out = n.handle(t(2_100), bytes(1, &Frame::Event(event_at(2, 2, 20))));
    assert_eq!(n.phase, Phase::Ready);
    let hellos = hellos_sent(&out);
    assert_eq!(hellos.len(), 1);
    let h = &hellos[&LinkId(1)][0];
    assert!(h.ready);
    assert_eq!(h.seq_vector, BTreeMap::from([(origin(2), 2)]));
}

#[test]
fn join_target_is_union_of_ready_hellos() {
    let mut n = joining(1, 3);
    // hub2 holds hub2's 1..=2 and hub3's 1; hub3 holds hub3's 1..=3. A not-ready peer's
    // vector does not count.
    let out = hello_from(
        &mut n,
        1,
        hello_of(2, true, BTreeMap::from([(origin(2), 2), (origin(3), 1)])),
    );
    assert_eq!(
        replay_requests(&out),
        vec![(LinkId(1), rr(2, 1, 2)), (LinkId(1), rr(3, 1, 1))]
    );
    hello_from(
        &mut n,
        2,
        hello_of(3, true, BTreeMap::from([(origin(3), 3), (origin(1), 7)])),
    );
    // Own origin (hub1's current incarnation) is never part of the target.
    assert_eq!(
        n.restart.lagging(n.delivery.seq_vector()),
        vec![(origin(2), 2), (origin(3), 3)]
    );
    for e in [event_at(2, 1, 10), event_at(2, 2, 20), event_at(3, 1, 15)] {
        n.handle(t(40), bytes(1, &Frame::Event(e)));
    }
    assert_eq!(n.phase, Phase::Joining, "hub3's 2..=3 are still missing");
    n.handle(t(50), bytes(2, &Frame::Event(event_at(3, 2, 25))));
    assert_eq!(n.phase, Phase::Joining);
    let out = n.handle(t(50), bytes(2, &Frame::Event(event_at(3, 3, 35))));
    assert_eq!(n.phase, Phase::Ready);
    let hellos = hellos_sent(&out);
    assert_eq!(
        hellos.keys().copied().collect::<Vec<_>>(),
        vec![LinkId(1), LinkId(2)]
    );
    assert!(hellos.values().flatten().all(|h| h.ready));
}

#[test]
fn ready_hello_with_nothing_to_fetch_finishes_the_join_at_once() {
    let mut n = joining(1, 2);
    let out = hello_from(&mut n, 1, hello_of(2, true, BTreeMap::new()));
    assert_eq!(n.phase, Phase::Ready);
    assert!(hellos_sent(&out)[&LinkId(1)][0].ready);
}

#[test]
fn joining_node_keeps_its_link_on_frames_of_a_server_it_does_not_know_yet() {
    // Restarted on a network.toml that predates a signed config adding hub9: hub9's events and beacons
    // flow before the replay or snapshot that brings the config. Dropped and counted, the link kept
    // (closing would lose the join, and every relink would close the same way).
    let mut n = joining(1, 3);
    hello_from(
        &mut n,
        1,
        hello_of(2, true, BTreeMap::from([(origin(2), 1)])),
    );
    assert_eq!(n.phase, Phase::Joining);
    let out = n.handle(t(40), bytes(1, &Frame::Event(probe_event(9, 1, 5))));
    assert_eq!(closes(&out), vec![]);
    let mut b = peer_beacon(2, 1, 0);
    b.origin.server = ServerId(9);
    b.hlc.server = ServerId(9);
    b.frontier = b.hlc;
    let out = n.handle(t(41), bytes(1, &Frame::Digest(Digest::from(b))));
    assert_eq!(closes(&out), vec![]);
    assert_eq!(n.snapshot().links.len(), 1);
    assert_eq!(n.snapshot().counters.unknown_origin_dropped, 2);
    assert!(n.snapshot().state.probes.is_empty());
    // Once Ready, a server never known is a protocol violation again.
    n.handle(t(50), bytes(1, &Frame::Event(event_at(2, 1, 10))));
    assert_eq!(n.phase, Phase::Ready);
    let out = n.handle(t(60), bytes(1, &Frame::Event(probe_event(9, 1, 5))));
    assert_eq!(closes(&out), vec![(LinkId(1), "unknown origin".into())]);
}

#[test]
fn second_hello_is_only_accepted_as_a_readiness_update() {
    let mut n = node(1, 3);
    hello_from(&mut n, 1, hello_of(2, false, BTreeMap::new()));
    // not ready -> ready, same incarnation: accepted.
    let out = n.handle(
        t(40),
        bytes(1, &Frame::Hello(hello_of(2, true, BTreeMap::new()))),
    );
    assert_eq!(closes(&out), vec![]);
    assert!(n.links[&LinkId(1)].hello.as_ref().is_some_and(|h| h.ready));
    // ready -> not ready (a genesis that went back to joining): accepted, no longer a ready peer.
    let out = n.handle(
        t(45),
        bytes(1, &Frame::Hello(hello_of(2, false, BTreeMap::new()))),
    );
    assert_eq!(closes(&out), vec![]);
    assert!(n.links[&LinkId(1)].hello.as_ref().is_some_and(|h| !h.ready));
    let out = n.handle(
        t(46),
        bytes(1, &Frame::Hello(hello_of(2, true, BTreeMap::new()))),
    );
    assert_eq!(closes(&out), vec![]);
    // The same readiness again is a duplicate.
    let out = n.handle(
        t(50),
        bytes(1, &Frame::Hello(hello_of(2, true, BTreeMap::new()))),
    );
    assert_eq!(closes(&out), vec![(LinkId(1), "duplicate hello".into())]);
    hello_from(&mut n, 2, hello_of(3, false, BTreeMap::new()));
    let other_incarnation = Hello {
        incarnation: Incarnation(999),
        ..hello_of(3, true, BTreeMap::new())
    };
    let out = n.handle(t(60), bytes(2, &Frame::Hello(other_incarnation)));
    assert_eq!(closes(&out), vec![(LinkId(2), "duplicate hello".into())]);
}

#[test]
fn readiness_update_counts_as_a_ready_peer_for_a_joining_node() {
    let mut n = joining(1, 2);
    hello_from(&mut n, 1, hello_of(2, false, BTreeMap::new()));
    assert!(!n.restart.seen_ready());
    let update = hello_of(2, true, BTreeMap::from([(origin(2), 1)]));
    let out = n.handle(t(40), bytes(1, &Frame::Hello(update)));
    assert_eq!(replay_requests(&out), vec![(LinkId(1), rr(2, 1, 1))]);
    assert!(n.restart.seen_ready());
    assert!(join_grace(&mut n, 2_000).is_empty());
    assert_eq!(n.phase, Phase::Joining);
    n.handle(t(2_100), bytes(1, &Frame::Event(event_at(2, 1, 10))));
    assert_eq!(n.phase, Phase::Ready);
}

// ---- A genesis that was a join ----

/// A ready hub2 whose history is ahead of any genesis: a higher rules version active, hub2's events 1..=2.
fn ahead_hello() -> Hello {
    Hello {
        active_rules_version: 6,
        max_rules_version: 6,
        ..hello_of(2, true, BTreeMap::from([(origin(2), 2)]))
    }
}

#[test]
fn a_genesis_by_grace_goes_back_to_joining_on_a_ready_peer_ahead_of_it() {
    // An external member started before the config adding it: no member links to it, its JoinGrace fires, it is
    // Ready on its own genesis (no config). Then the network links to it.
    let mut n = joining(1, 2);
    join_grace(&mut n, 2_000);
    assert_eq!(n.phase, Phase::Ready);
    let out = hello_from(&mut n, 1, ahead_hello());
    assert_eq!(n.phase, Phase::Joining, "not the network's genesis");
    assert_eq!(n.snapshot().counters.genesis_rejoins, 1);
    // Its peer is told it is joining after all, and it joins from that peer like a restarted node.
    let hellos = hellos_sent(&out);
    assert_eq!(
        hellos[&LinkId(1)]
            .iter()
            .map(|h| h.ready)
            .collect::<Vec<_>>(),
        vec![false],
        "after the LinkUp Hello (ready) a fresh one says joining"
    );
    assert_eq!(replay_requests(&out), vec![(LinkId(1), rr(2, 1, 2))]);
    assert!(refused(&inject(&mut n, 1, InjectOp::Probe { value: 1 })));
    // No second genesis: it waits for the history however long it takes.
    assert!(join_grace(&mut n, 2_400).is_empty());
    tick(&mut n, 2_500);
    assert_eq!(n.phase, Phase::Joining);
    n.handle(t(2_600), bytes(1, &Frame::Event(event_at(2, 1, 10))));
    let out = n.handle(t(2_600), bytes(1, &Frame::Event(event_at(2, 2, 20))));
    assert_eq!(n.phase, Phase::Ready);
    assert!(hellos_sent(&out)[&LinkId(1)][0].ready);
    // Joined: a later ready peer ahead of it does not send it back.
    hello_from(
        &mut n,
        2,
        Hello {
            active_rules_version: 9,
            ..hello_of(2, true, BTreeMap::new())
        },
    );
    assert_eq!(n.phase, Phase::Ready);
    assert_eq!(n.snapshot().counters.genesis_rejoins, 1);
}

#[test]
fn a_genesis_by_grace_goes_back_to_joining_on_a_peer_pruned_beyond_it() {
    let mut n = joining(1, 2);
    join_grace(&mut n, 2_000);
    let h = Hello {
        active_rules_version: 4,
        max_rules_version: 4,
        pruned: BTreeMap::from([(origin(2), 5)]),
        ..hello_of(2, true, BTreeMap::from([(origin(2), 7)]))
    };
    let out = hello_from(&mut n, 1, h);
    assert_eq!(n.phase, Phase::Joining);
    assert!(
        n.snapshot_join,
        "the peer cannot replay what it lacks: snapshot join"
    );
    let snapshot_requests = sent_frames(&out)
        .into_values()
        .flatten()
        .filter(|f| matches!(f, Frame::SnapshotRequest(_)))
        .count();
    assert_eq!(snapshot_requests, 1);
}

#[test]
fn genesis_peers_of_a_starting_network_still_merge() {
    // The first start of a network: two nodes each Ready at genesis meet. Neither is ahead: both stay Ready and merge
    // by replay, and that first ready peer settles it (a later one ahead does not send the node back).
    let mut n = joining(1, 3);
    join_grace(&mut n, 2_000);
    let out = hello_from(
        &mut n,
        1,
        hello_of(2, true, BTreeMap::from([(origin(2), 1)])),
    );
    assert_eq!(n.phase, Phase::Ready);
    assert!(hellos_sent(&out).is_empty(), "only the LinkUp Hello");
    hello_from(
        &mut n,
        2,
        Hello {
            active_rules_version: 6,
            ..hello_of(3, true, BTreeMap::new())
        },
    );
    assert_eq!(n.phase, Phase::Ready);
    assert_eq!(n.snapshot().counters.genesis_rejoins, 0);
}

#[test]
fn a_joined_node_is_never_sent_back_by_a_peer_ahead_of_it() {
    // Ready by a join (not by JoinGrace): a peer whose rules are ahead (an activation still in flight) changes
    // nothing.
    let mut n = joining(1, 3);
    hello_from(&mut n, 1, hello_of(2, true, BTreeMap::new()));
    assert_eq!(n.phase, Phase::Ready);
    hello_from(
        &mut n,
        2,
        Hello {
            active_rules_version: 6,
            ..hello_of(3, true, BTreeMap::new())
        },
    );
    assert_eq!(n.phase, Phase::Ready);
    assert_eq!(n.snapshot().counters.genesis_rejoins, 0);
}

/// A node that joined onto a genesis log (it took the Hello of a node Ready only by `JoinGrace` first) goes back to
/// `Joining` on a ready peer that cannot replay what it lacks, even after a first ready peer that was not ahead. From a
/// peer that can replay, it stays Ready.
#[test]
fn a_node_joined_on_a_genesis_rejoins_from_a_peer_pruned_beyond_it() {
    let mut n = joining(1, 4);
    // hub3, Ready by grace on its genesis, answers first: the join is done at once.
    hello_from(&mut n, 1, hello_of(3, true, BTreeMap::new()));
    assert_eq!(n.phase, Phase::Ready);
    // Another genesis, not ahead, does not end the check; a peer that can replay what this node lacks does not send it
    // back either (replay brings it).
    hello_from(&mut n, 3, hello_of(4, true, BTreeMap::new()));
    hello_from(
        &mut n,
        4,
        hello_of(2, true, BTreeMap::from([(origin(2), 1)])),
    );
    assert_eq!(n.phase, Phase::Ready);
    n.handle(t(40), Input::LinkDown { link: LinkId(4) });
    let pruned = Hello {
        pruned: BTreeMap::from([(origin(2), 5)]),
        ..hello_of(2, true, BTreeMap::from([(origin(2), 7)]))
    };
    let out = hello_from(&mut n, 2, pruned);
    assert_eq!(n.phase, Phase::Joining);
    assert!(n.snapshot_join);
    assert_eq!(n.snapshot().counters.genesis_rejoins, 1);
    assert!(hellos_sent(&out)[&LinkId(1)].iter().all(|h| !h.ready));
}

/// A node that joined the network's history (its ready peer advertised another server's events) is not checked as a
/// genesis: after a split another branch's prune horizon beyond what it holds is normal (that branch's Merges
/// subsumed ranges it never fetched), and a rejoin would take it off its own branch.
#[test]
fn a_node_joined_on_the_networks_history_stays_ready_on_a_peer_pruned_beyond_it() {
    let mut n = joining(1, 4);
    let history = hello_of(3, true, BTreeMap::from([(origin(2), 1), (origin(3), 1)]));
    let out = hello_from(&mut n, 1, history);
    assert_eq!(replay_requests(&out).len(), 2);
    n.handle(t(30), bytes(1, &Frame::Event(event_at(2, 1, 10))));
    n.handle(t(30), bytes(1, &Frame::Event(event_at(3, 1, 11))));
    assert_eq!(n.phase, Phase::Ready);
    let pruned = Hello {
        pruned: BTreeMap::from([(origin(2), 5)]),
        ..hello_of(2, true, BTreeMap::from([(origin(2), 7)]))
    };
    hello_from(&mut n, 2, pruned);
    assert_eq!(n.phase, Phase::Ready);
    assert_eq!(n.snapshot().counters.genesis_rejoins, 0);
}

/// The join target is what the ready peers still linked advertised. A ready peer that went away (crashed) before
/// delivering its last events no longer holds the node `Joining`.
#[test]
fn a_join_target_leaves_out_a_ready_peer_that_went_away() {
    let mut n = joining(1, 3);
    hello_from(
        &mut n,
        1,
        hello_of(2, true, BTreeMap::from([(origin(2), 1)])),
    );
    hello_from(
        &mut n,
        2,
        hello_of(3, true, BTreeMap::from([(origin(2), 1), (origin(3), 2)])),
    );
    n.handle(t(50), bytes(1, &Frame::Event(event_at(2, 1, 10))));
    assert_eq!(n.phase, Phase::Joining, "hub3's events are missing");
    // hub3 crashes before its events reach this node; nobody else holds them.
    n.handle(t(60), Input::LinkDown { link: LinkId(2) });
    tick(&mut n, 100);
    assert_eq!(n.phase, Phase::Ready);
    // No ready peer linked: not caught up.
    let mut n = joining(1, 3);
    hello_from(
        &mut n,
        1,
        hello_of(2, true, BTreeMap::from([(origin(2), 1)])),
    );
    n.handle(t(60), Input::LinkDown { link: LinkId(1) });
    tick(&mut n, 100);
    assert_eq!(n.phase, Phase::Joining);
}

#[test]
fn a_join_target_leaves_out_events_foreign_to_the_joining_nodes_branch() {
    // hub1's previous incarnation partitioned alone ({1}, cut: hub2 up to 1) and died. Restarted, the node takes that
    // Partition from hub2's replay and is on its branch, where hub2's later events are foreign: it never wants them
    // (no cross-branch replay), so a target counting them would keep it Joining, and its branch would never offer
    // at the heal.
    let mut n = joining(1, 3);
    let old = origin_inc(1, 50);
    let partition = Event {
        payload: Payload::Partition {
            side: BTreeSet::from([ServerId(1)]),
            cut: BTreeMap::from([(old, 0), (origin(2), 1)]),
        },
        ..event_of_inc(1, 50, 1, 20)
    };
    hello_from(
        &mut n,
        1,
        hello_of(2, true, BTreeMap::from([(origin(2), 3), (old, 1)])),
    );
    for e in [event_at(2, 1, 10), partition] {
        n.handle(t(40), bytes(1, &Frame::Event(e)));
    }
    assert_eq!(n.log.foreign_above(origin(2)), Some(1));
    tick(&mut n, 100);
    assert_eq!(n.phase, Phase::Ready);
}

#[test]
fn restarted_hlc_above_max_held_stamp() {
    let mut n = joining(1, 2);
    hello_from(
        &mut n,
        1,
        hello_of(2, true, BTreeMap::from([(origin(2), 1)])),
    );
    // An event held from the replay, stamped well ahead of this node's clock; inserted into
    // the log directly, so only the Joining -> Ready step can lift the clock.
    let ahead = event_at(2, 1, 50_000);
    n.log.insert(ahead.clone());
    assert!(n.hlc.last() < ahead.stamp);
    n.restart.on_ready_hello(n.me, &BTreeMap::new());
    n.delivery.accept_own(&ahead);
    tick(&mut n, 500);
    assert_eq!(n.phase, Phase::Ready);
    assert!(n.hlc.last() >= ahead.stamp);
    let own = created_event(&inject(&mut n, 1, InjectOp::Probe { value: 1 }));
    assert!(own.stamp > ahead.stamp);
}

// ---- Restart detection ----

/// hub1 of 3 (Ready), links to hub2 (1) and hub3 (2). hub2's incarnation 102 created a user
/// and a probe; then hub2 crashed and its link went down.
fn hub1_holding_hub2_user() -> Node {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    n.handle(
        t(10),
        bytes(1, &Frame::Event(user_connect(2, 1, 10, 1, "alice"))),
    );
    n.handle(t(20), bytes(1, &Frame::Event(event_at(2, 2, 20))));
    assert_eq!(n.snapshot().state.users.len(), 1);
    n.handle(t(30), Input::LinkDown { link: LinkId(1) });
    n
}

/// hub2's incarnation `inc` comes up on a new direct link `link` at `ms`: its Hello.
fn hub2_hello(n: &mut Node, ms: u64, link: u64, inc: u64) {
    n.up_with_preamble(t(ms), LinkId(link), ServerId(2));
    let hello = Hello {
        incarnation: Incarnation(inc),
        ..hello_of(2, true, BTreeMap::new())
    };
    n.handle(t(ms), bytes(link, &Frame::Hello(hello)));
}

#[test]
fn restart_detected_from_the_hello_of_the_new_incarnation() {
    let mut n = hub1_holding_hub2_user();
    // hub2's new incarnation 202 beacons through hub3 before any Hello from it: a beacon alone
    // never raises an incarnation, so nothing is detected.
    let out = n.handle(
        t(300),
        bytes(
            2,
            &Frame::Digest(Digest::from(beacon_of(2, 202, 1, 0, 300))),
        ),
    );
    assert_eq!(out, vec![], "dropped, not forwarded");
    tick(&mut n, 500);
    assert!(restarts_created(&n).is_empty());
    // Its Hello on a direct link confirms 202.
    hub2_hello(&mut n, 600, 3, 202);
    assert!(restarts_created(&n).is_empty(), "detection runs at tick");
    tick(&mut n, 1_000);
    assert_eq!(restarts_created(&n), vec![(ServerId(2), Incarnation(102))]);
    assert_eq!(excludes_created(&n), vec![(origin(2), 2)]);
    let snap = n.snapshot();
    assert!(
        snap.state.users.is_empty(),
        "the old incarnation's user is gone"
    );
    assert_eq!(
        snap.state.restarted.get(&ServerId(2)),
        Some(&Incarnation(103))
    );
    assert!(snap.state.excluded.contains_key(&origin(2)));
    // The probe stays (only users are owned by an incarnation).
    assert!(snap.state.probes.contains(&(origin(2), 2)));
}

#[test]
fn old_incarnation_users_removed_once() {
    let mut n = hub1_holding_hub2_user();
    hub2_hello(&mut n, 300, 3, 202);
    for ms in [500, 1_000, 1_500] {
        tick(&mut n, ms);
    }
    assert_eq!(restarts_created(&n).len(), 1);
    assert_eq!(excludes_created(&n).len(), 1);
    // A node that already has someone else's ServerRestarted and Exclude emits neither.
    let mut m = hub1_holding_hub2_user();
    m.handle(
        t(300),
        bytes(2, &Frame::Event(event_of_inc(2, 202, 1, 300))),
    );
    let theirs = Event {
        payload: Payload::ServerRestarted {
            server: ServerId(2),
            old_incarnation: Incarnation(102),
        },
        ..event_at(3, 1, 310)
    };
    m.handle(t(310), bytes(2, &Frame::Event(theirs)));
    m.handle(
        t(320),
        bytes(2, &Frame::Event(exclude_event(3, 2, 320, origin(2), 2))),
    );
    assert!(m.snapshot().state.users.is_empty());
    tick(&mut m, 500);
    assert_eq!(restarts_created(&m), vec![]);
    assert_eq!(excludes_created(&m), vec![]);
}

#[test]
fn a_later_restart_of_the_same_server_is_detected_again() {
    let mut n = hub1_holding_hub2_user();
    // Incarnation 202 comes up and creates an event, then crashes too; 302 comes up.
    hub2_hello(&mut n, 300, 3, 202);
    n.handle(
        t(300),
        bytes(3, &Frame::Event(event_of_inc(2, 202, 1, 300))),
    );
    tick(&mut n, 500);
    n.handle(t(600), Input::LinkDown { link: LinkId(3) });
    hub2_hello(&mut n, 700, 4, 302);
    tick(&mut n, 1_000);
    assert_eq!(
        restarts_created(&n),
        vec![
            (ServerId(2), Incarnation(102)),
            (ServerId(2), Incarnation(202))
        ]
    );
    assert_eq!(
        excludes_created(&n),
        vec![(origin(2), 2), (origin_inc(2, 202), 1)]
    );
}

#[test]
fn joining_or_excluded_nodes_do_not_emit_restart_events() {
    let mut n = joining(1, 3);
    hello_from(&mut n, 1, hello_of(2, false, BTreeMap::new()));
    n.handle(t(40), bytes(1, &Frame::Event(event_at(2, 1, 10))));
    n.handle(t(50), bytes(1, &Frame::Event(event_of_inc(2, 202, 1, 50))));
    tick(&mut n, 500);
    assert_eq!(restarts_created(&n), vec![]);
    // Excluded: no fences, no ServerRestarted.
    let mut m = hub1_holding_hub2_user();
    m.handle(
        t(250),
        bytes(2, &Frame::Event(exclude_event(3, 1, 250, origin(1), 0))),
    );
    m.handle(
        t(300),
        bytes(2, &Frame::Event(event_of_inc(2, 202, 1, 300))),
    );
    tick(&mut m, 500);
    assert_eq!(restarts_created(&m), vec![]);
    assert_eq!(excludes_created(&m), vec![]);
}

/// A node Ready only by `JoinGrace` holds whatever the restarted servers around it relayed, not the network's
/// history: it excludes no old incarnation at its contiguous seq until its first ready peer settled that its genesis
/// is the network's. Here hub2's new incarnation 202, still joining itself, relays two events of the old one 102,
/// whose later events the rest of the network may already have folded.
#[test]
fn a_genesis_by_grace_emits_no_restart_events_until_a_ready_peer_settles_it() {
    let mut n = joining(1, 3);
    join_grace(&mut n, 2_000);
    assert_eq!(n.phase, Phase::Ready);
    hello_from(
        &mut n,
        1,
        Hello {
            incarnation: Incarnation(202),
            ..hello_of(2, false, BTreeMap::new())
        },
    );
    n.handle(t(2_100), bytes(1, &Frame::Event(event_at(2, 1, 10))));
    n.handle(t(2_100), bytes(1, &Frame::Event(event_at(2, 2, 20))));
    assert_eq!(n.delivery.contig(origin(2)), 2);
    tick(&mut n, 2_500);
    assert!(no_restart_events(&n), "genesis not settled yet");
    // A first ready peer that is not ahead: the genesis is the network's, and restart detection runs.
    hello_from(&mut n, 2, hello_of(3, true, BTreeMap::new()));
    assert_eq!(n.phase, Phase::Ready);
    tick(&mut n, 3_000);
    assert_eq!(restarts_created(&n), vec![(ServerId(2), Incarnation(102))]);
    assert_eq!(excludes_created(&n), vec![(origin(2), 2)]);
}

// ---- Mesh: crash and replay join ----

impl Mesh {
    /// Crashes node `i` and starts it again with incarnation `inc`, Joining, with fresh links
    /// to its former neighbours.
    fn crash_restart(&mut self, i: usize, inc: u64) {
        let peers: BTreeSet<usize> = self
            .wiring
            .iter()
            .filter(|&(&(x, _), _)| x == i)
            .map(|(_, &(y, _))| y)
            .collect();
        for &p in &peers {
            self.disconnect(i, p);
        }
        let cfg = self.nodes[i].cfg.clone();
        self.nodes[i] = Node::new(cfg, Incarnation(inc), t(self.now_ms)).0;
        for &p in &peers {
            self.connect(i, p);
        }
        self.run();
    }

    /// Ticks every node every 500 ms in `(from_ms, to_ms]`.
    fn ticks(&mut self, from_ms: u64, to_ms: u64) {
        let mut ms = from_ms - from_ms % 500 + 500;
        while ms <= to_ms {
            self.tick_all(ms);
            ms += 500;
        }
    }
}

#[test]
fn restarted_node_matches_peer_hash() {
    let edges = [(0, 1), (1, 2), (0, 2)];
    let mut m = Mesh::new(3, &edges);
    m.run();
    m.ticks(0, 1_000);
    // Writes everywhere, users on hub3, compaction as W advances.
    let mut req = 0;
    for k in 0..12u64 {
        let ms = 1_000 + k * 100;
        m.now_ms = ms;
        req += 1;
        m.inject_op((k % 3) as usize, req, InjectOp::Probe { value: k }, ms);
        m.run();
        if ms.is_multiple_of(500) {
            m.tick_all(ms);
        }
    }
    req += 1;
    m.inject_op(2, req, connect(1, "carol"), 2_200);
    m.run();
    m.ticks(2_200, 3_000);
    assert!(m.nodes[0].snapshot().counters.compactions > 0);
    let old_hub3 = m.nodes[2].origin();
    // hub3 crashes and restarts as incarnation 1003.
    m.now_ms = 3_100;
    m.crash_restart(2, 1_003);
    let snap = m.nodes[2].snapshot();
    assert_eq!(
        snap.phase,
        Phase::Ready,
        "joined by replay from the ready peers"
    );
    assert_eq!(snap.seq_vector, m.nodes[0].snapshot().seq_vector);
    m.ticks(3_100, 6_000);
    m.assert_converged();
    let new_hub3 = m.nodes[2].origin();
    for (i, n) in m.nodes.iter().enumerate() {
        let snap = n.snapshot();
        let c = snap.counters;
        assert_eq!(snap.phase, Phase::Ready, "node {i}");
        assert_eq!((c.adoptions, c.snapshots_loaded), (0, 0), "node {i}");
        assert_eq!(snap.pruned, BTreeMap::new(), "node {i}");
        // The old incarnation's user is gone everywhere; the probes stay.
        assert!(snap.state.users.is_empty(), "node {i}");
        assert!(snap.state.excluded.contains_key(&old_hub3), "node {i}");
        assert!(!snap.state.excluded.contains_key(&new_hub3), "node {i}");
        assert_eq!(snap.state.probes.len(), 12, "node {i}");
    }
    // Writes on the restarted node reach everyone.
    req += 1;
    m.inject_op(2, req, InjectOp::Probe { value: 99 }, 6_100);
    m.run();
    m.ticks(6_100, 7_000);
    m.assert_converged();
    assert!(m.nodes[0].snapshot().state.probes.contains(&(new_hub3, 99)));
}

#[test]
fn old_origin_excluded_and_w_advances() {
    let edges = [(0, 1), (1, 2), (0, 2)];
    let mut m = Mesh::new(3, &edges);
    m.run();
    m.ticks(0, 1_000);
    for k in 0..6u64 {
        let ms = 1_000 + k * 100;
        m.now_ms = ms;
        m.inject_op((k % 3) as usize, k + 1, InjectOp::Probe { value: k }, ms);
        m.run();
    }
    m.ticks(1_500, 2_000);
    let old_hub3 = m.nodes[2].origin();
    let last_old = m.nodes[2].own.created.last().expect("hub3 created").stamp;
    // hub3 crashes and stays down: W stops at its last promise.
    m.now_ms = 2_100;
    m.disconnect(0, 2);
    m.disconnect(1, 2);
    m.ticks(2_100, 4_000);
    let w_down = m.nodes[0].snapshot().watermark.expect("watermark");
    // It comes back as incarnation 1003: the old origin is excluded, and W moves past the
    // crash.
    m.now_ms = 4_100;
    let cfg = m.nodes[2].cfg.clone();
    m.nodes[2] = Node::new(cfg, Incarnation(1_003), t(4_100)).0;
    m.connect(0, 2);
    m.connect(1, 2);
    m.run();
    m.ticks(4_100, 7_000);
    for (i, n) in m.nodes.iter().enumerate() {
        let snap = n.snapshot();
        assert!(snap.state.excluded.contains_key(&old_hub3), "node {i}");
        let w = snap.watermark.expect("watermark");
        assert!(w > last_old, "node {i}: {w:?} <= {last_old:?}");
        assert!(w > w_down, "node {i}: W advanced");
    }
    m.assert_converged();
}

// ---- Trusting incarnations (security fixes H1, H2, M1) ----

/// hub`s`'s own `ServerRestarted` for `old`, as event `seq` of its incarnation `inc`.
fn own_restart(s: u32, inc: u64, seq: u64, ms: u64, old: u64) -> Event {
    Event {
        payload: Payload::ServerRestarted {
            server: ServerId(s),
            old_incarnation: Incarnation(old),
        },
        ..event_of_inc(s, inc, seq, ms)
    }
}

/// No `ServerRestarted` and no `Exclude` created.
fn no_restart_events(n: &Node) -> bool {
    restarts_created(n).is_empty() && excludes_created(n).is_empty()
}

/// H1 probe: hub1 is linked to hub2 (Hello: incarnation 102); hub3 relays an event of
/// `(hub2, u64::MAX - 1)`. Its incarnation is above its own stamp: refused, link closed.
#[test]
fn relayed_event_of_an_implausible_incarnation_closes_its_link() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let forged = event_of_inc(2, u64::MAX - 1, 1, 100);
    let out = n.handle(t(100), bytes(2, &Frame::Event(forged)));
    assert_eq!(
        closes(&out),
        vec![(LinkId(2), "implausible incarnation".into())]
    );
    for ms in [500, 1_000] {
        tick(&mut n, ms);
    }
    assert!(no_restart_events(&n));
    assert_eq!(n.liveness.current_origin(ServerId(2)), Some(origin(2)));
    assert_eq!(n.liveness.confirmed_origin(ServerId(2)), Some(origin(2)));
    assert_eq!(n.delivery.contig(origin_inc(2, u64::MAX - 1)), 0);
}

/// H1 (b), (c): a plausible newer incarnation of hub2, relayed by hub3 while hub2's direct link
/// says 102, is stored like any event but neither becomes current nor triggers restart
/// detection, not even with a `ServerRestarted` of its own.
#[test]
fn relayed_newer_incarnation_of_a_linked_server_changes_nothing() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let x = T0 + 50;
    n.handle(t(100), bytes(2, &Frame::Event(event_of_inc(2, x, 1, 100))));
    let out = n.handle(
        t(110),
        bytes(2, &Frame::Event(own_restart(2, x, 2, 110, 102))),
    );
    assert_eq!(closes(&out), vec![]);
    assert_eq!(n.delivery.contig(origin_inc(2, x)), 2);
    for ms in [500, 1_000] {
        tick(&mut n, ms);
    }
    assert!(no_restart_events(&n));
    assert_eq!(n.liveness.current_origin(ServerId(2)), Some(origin(2)));
    assert_eq!(n.liveness.confirmed_origin(ServerId(2)), Some(origin(2)));
    // hub2's real beacons still count.
    n.handle(
        t(1_100),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_of(2, 102, 1, 0, 1_100))),
        ),
    );
    tick(&mut n, 1_500);
    assert_eq!(reachable(&n), vec![1, 2]);
}

/// H1 (c): without a direct link, an applied event of a newer incarnation makes it current but
/// is no evidence of a restart; hub2's own `ServerRestarted` from the new incarnation is.
#[test]
fn only_the_servers_own_restart_event_confirms_a_relayed_incarnation() {
    let mut n = hub1_holding_hub2_user();
    n.handle(
        t(300),
        bytes(2, &Frame::Event(event_of_inc(2, 202, 1, 300))),
    );
    for ms in [500, 1_000] {
        tick(&mut n, ms);
    }
    assert!(no_restart_events(&n));
    assert_eq!(
        n.liveness.current_origin(ServerId(2)),
        Some(origin_inc(2, 202))
    );
    assert_eq!(n.snapshot().state.users.len(), 1);
    n.handle(
        t(1_100),
        bytes(2, &Frame::Event(own_restart(2, 202, 2, 1_100, 102))),
    );
    tick(&mut n, 1_500);
    // hub2's own ServerRestarted applied already; hub1 adds the Exclude.
    assert_eq!(restarts_created(&n), vec![]);
    assert_eq!(excludes_created(&n), vec![(origin(2), 2)]);
    assert!(n.snapshot().state.users.is_empty());
}

/// H2 probe: right after link-up, neighbour hub2 sends `Beacon{origin: (hub3, u64::MAX - 1)}`:
/// refused, link closed, no guess recorded.
#[test]
fn implausible_first_contact_beacon_closes_its_link() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let out = n.handle(
        t(100),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_of(3, u64::MAX - 1, 1, 0, 100))),
        ),
    );
    assert_eq!(
        closes(&out),
        vec![(LinkId(1), "implausible incarnation".into())]
    );
    assert_eq!(n.liveness.current_origin(ServerId(3)), None);
}

/// H2: a plausible but made-up first-contact guess for hub3 (above its real incarnation) is
/// replaced by hub3's first applied event, and its real beacons then count.
#[test]
fn first_contact_guess_is_replaced_by_the_first_applied_event() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.handle(
        t(100),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_of(3, T0 + 90, 1, 0, 100))),
        ),
    );
    assert_eq!(
        n.liveness.current_origin(ServerId(3)),
        Some(origin_inc(3, T0 + 90))
    );
    n.handle(t(110), bytes(1, &Frame::Event(event_at(3, 1, 110))));
    assert_eq!(n.liveness.current_origin(ServerId(3)), Some(origin(3)));
    n.handle(
        t(120),
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_of(3, 103, 1, 1, 120))),
        ),
    );
    tick(&mut n, 500);
    assert_eq!(reachable(&n), vec![1, 3]);
}

/// M1: at most two incarnations of a server above its confirmed one may have accepted
/// events; seq 1 of a third is dropped (counted, not forwarded) until one of them is excluded.
/// Incarnations below the confirmed one are history and not limited.
#[test]
fn seq_one_of_a_third_unconfirmed_incarnation_is_dropped() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    for inc in [T0 + 1, T0 + 2] {
        n.handle(
            t(100),
            bytes(2, &Frame::Event(event_of_inc(2, inc, 1, 100))),
        );
        assert_eq!(n.delivery.contig(origin_inc(2, inc)), 1);
    }
    let out = n.handle(
        t(100),
        bytes(2, &Frame::Event(event_of_inc(2, T0 + 3, 1, 100))),
    );
    assert_eq!(out, vec![], "dropped: not acked, not forwarded, link kept");
    assert_eq!(n.delivery.contig(origin_inc(2, T0 + 3)), 0);
    assert_eq!(n.snapshot().counters.incarnations_dropped, 1);
    n.handle(t(100), bytes(2, &Frame::Event(event_of_inc(2, 50, 1, 100))));
    assert_eq!(n.delivery.contig(origin_inc(2, 50)), 1);
    // Excluding one frees its slot.
    n.handle(
        t(150),
        bytes(
            2,
            &Frame::Event(exclude_event(3, 1, 150, origin_inc(2, T0 + 1), 1)),
        ),
    );
    n.handle(
        t(200),
        bytes(2, &Frame::Event(event_of_inc(2, T0 + 3, 1, 200))),
    );
    assert_eq!(n.delivery.contig(origin_inc(2, T0 + 3)), 1);
}

/// M1 follow-up: an incarnation the state knows dead (an applied `ServerRestarted` for it)
/// takes no slot. A Merge of two or more sides empties `excluded`, so a node with no link to the server, which
/// excluded nothing itself, dropped seq 1 of its third incarnation for good: the Excludes that would free a slot were
/// that incarnation's own events.
#[test]
fn a_dead_incarnation_takes_no_unconfirmed_slot() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    for inc in [T0 + 1, T0 + 2] {
        n.handle(
            t(100),
            bytes(2, &Frame::Event(event_of_inc(2, inc, 1, 100))),
        );
    }
    n.handle(
        t(100),
        bytes(2, &Frame::Event(event_of_inc(2, T0 + 3, 1, 100))),
    );
    assert_eq!(n.delivery.contig(origin_inc(2, T0 + 3)), 0, "no slot");
    // hub3 records hub2's restart: every incarnation up to T0 + 2 is dead.
    let restarted = Event {
        payload: Payload::ServerRestarted {
            server: ServerId(2),
            old_incarnation: Incarnation(T0 + 2),
        },
        ..event_at(3, 1, 150)
    };
    n.handle(t(150), bytes(2, &Frame::Event(restarted)));
    assert_eq!(
        n.log.state().restarted.get(&ServerId(2)),
        Some(&Incarnation(T0 + 3))
    );
    n.handle(
        t(200),
        bytes(2, &Frame::Event(event_of_inc(2, T0 + 3, 1, 200))),
    );
    assert_eq!(n.delivery.contig(origin_inc(2, T0 + 3)), 1);
}

/// Follow-up: a beacon never raises a known incarnation, but once the state
/// knows the current one dead (an applied `ServerRestarted`), a newer one's beacons count. A restarted server whose
/// events never reach this node (they stay on its own branch) is then reachable here without a direct link, so a
/// heal can name its branch.
#[test]
fn a_new_incarnations_beacons_count_once_the_old_one_is_known_dead() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.handle(t(100), bytes(1, &Frame::Event(event_at(3, 1, 100))));
    assert_eq!(n.liveness.current_origin(ServerId(3)), Some(origin(3)));
    let beacon = |no, ms| {
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_of(3, 203, no, 0, ms))),
        )
    };
    n.handle(t(110), beacon(1, 110));
    assert_eq!(n.liveness.current_origin(ServerId(3)), Some(origin(3)));
    let restarted = Event {
        payload: Payload::ServerRestarted {
            server: ServerId(3),
            old_incarnation: Incarnation(103),
        },
        ..event_at(2, 1, 120)
    };
    n.handle(t(120), bytes(1, &Frame::Event(restarted)));
    n.handle(t(130), beacon(2, 130));
    assert_eq!(
        n.liveness.current_origin(ServerId(3)),
        Some(origin_inc(3, 203))
    );
    tick(&mut n, 140);
    assert!(reachable(&n).contains(&3));
}

/// A first-contact guess whose server went silent (hub3's old incarnation never made an
/// event, so nothing applied ever replaced the guess) takes the restarted incarnation's beacons; while the guess is
/// still heard, a newer incarnation's beacon is refused as before.
#[test]
fn a_silent_first_contact_guess_takes_a_new_incarnation() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let digest = |s, inc, no, ms| {
        bytes(
            1,
            &Frame::Digest(Digest::from(beacon_of(s, inc, no, 0, ms))),
        )
    };
    n.handle(t(100), digest(2, 102, 1, 100));
    n.handle(t(100), digest(3, 103, 1, 100));
    tick(&mut n, 200);
    assert!(reachable(&n).contains(&3));
    n.handle(t(300), digest(3, 203, 1, 300));
    assert_eq!(n.liveness.current_origin(ServerId(3)), Some(origin(3)));
    // hub2 stays heard; hub3's guess times out.
    for (no, ms) in [(2, 1_000), (3, 2_000), (4, 3_000)] {
        n.handle(t(ms), digest(2, 102, no, ms));
        tick(&mut n, ms);
    }
    assert!(!reachable(&n).contains(&3));
    n.handle(t(3_100), digest(3, 203, 2, 3_100));
    assert_eq!(
        n.liveness.current_origin(ServerId(3)),
        Some(origin_inc(3, 203))
    );
    tick(&mut n, 3_200);
    assert!(reachable(&n).contains(&3));
}
