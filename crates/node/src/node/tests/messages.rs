//! Node behaviour: flooded messages, the visible set,
//! majority, `StateChanged` and `settling`.

use crate::io::{MAX_MSG_TAG_BYTES, MAX_MSG_TAGS, MAX_MSG_TEXT_BYTES, Message, MsgKind, MsgTarget};
use crate::msgbuf::{MSG_CAP, MsgBuf};

use super::*;

// ---- Helpers ----

/// LinkUp to `peer` on `link`, then its Hello.
fn establish_peer(n: &mut Node, link: u64, peer: u32) {
    n.up_with_preamble(t(1), LinkId(link), ServerId(peer));
    let out = n.handle(t(1), bytes(link, &Frame::Hello(peer_hello(peer))));
    assert_eq!(without_positions(out), vec![]);
}

/// A message from hub`s`'s current origin, stamped at `T0 + 5`.
fn msg(s: u32, msg_seq: u64, after_seq: u64) -> Message {
    Message {
        origin: origin(s),
        msg_seq,
        stamp: stamp_of(s, T0 + 5, u32::try_from(msg_seq).expect("small")),
        after_seq,
        from: sid(s as u8),
        target: MsgTarget::Channel("#c".into()),
        kind: MsgKind::Privmsg,
        text: format!("hello {msg_seq}"),
        tags: BTreeMap::new(),
    }
}

fn send_msg(n: &mut Node, ms: u64, text: &str) -> Vec<Output> {
    n.handle(
        t(ms),
        Input::SendMessage {
            from: sid(1),
            target: MsgTarget::Channel("#c".into()),
            kind: MsgKind::Privmsg,
            text: text.into(),
            tags: BTreeMap::from([("+draft/react".to_string(), "x".to_string())]),
        },
    )
}

fn recv(n: &mut Node, ms: u64, link: u64, m: &Message) -> Vec<Output> {
    n.handle(t(ms), bytes(link, &Frame::Message(m.clone())))
}

/// `(server, msg_seq)` of every `Deliver`, in order.
fn delivered(out: &[Output]) -> Vec<(u32, u64)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Deliver { message, .. } => Some((message.origin.server.0, message.msg_seq)),
            _ => None,
        })
        .collect()
}

/// Links that got a message frame, with the `(server, msg_seq)`s sent on each.
fn message_sends(out: &[Output]) -> BTreeMap<LinkId, Vec<(u32, u64)>> {
    sent_frames(out)
        .into_iter()
        .filter_map(|(link, frames)| {
            let ms: Vec<(u32, u64)> = frames
                .into_iter()
                .filter_map(|f| match f {
                    Frame::Message(m) => Some((m.origin.server.0, m.msg_seq)),
                    _ => None,
                })
                .collect();
            (!ms.is_empty()).then_some((link, ms))
        })
        .collect()
}

fn state_changes(out: &[Output]) -> Vec<(Vec<(OriginId, u64)>, bool)> {
    out.iter()
        .filter_map(|o| match o {
            Output::StateChanged { inserted, full, .. } => {
                Some((inserted.iter().map(|e| (e.origin, e.seq)).collect(), *full))
            }
            _ => None,
        })
        .collect()
}

fn visibility_changes(out: &[Output]) -> Vec<Vec<u32>> {
    out.iter()
        .filter_map(|o| match o {
            Output::VisibilityChanged { visible } => Some(visible.iter().map(|s| s.0).collect()),
            _ => None,
        })
        .collect()
}

fn visible(n: &Node) -> Vec<u32> {
    n.snapshot().visible.iter().map(|s| s.0).collect()
}

/// hub1 with links 1 (hub2, v3), 2 (hub3, v3) and 3 (hub4, v2), every peer visible (a node
/// releases a message only once its origin's server is visible) and kept reachable for 60 s.
fn hub1_of_four() -> Node {
    let mut n = node_with(1, 4, |c| c.reachability_timeout_ms = 60_000);
    establish_peer(&mut n, 1, 2);
    establish_peer(&mut n, 2, 3);
    establish_peer(&mut n, 3, 4);
    show(&mut n, &[(1, 2), (2, 3), (3, 4)]);
    n
}

/// `hub1_of_four` with the default reachability timeout and no peer heard yet (none visible).
fn hub1_of_four_unheard() -> Node {
    // A message stream test: no Partition (hub3 and hub4 are never heard, hub2 comes and goes).
    let mut n = node_with(1, 4, |c| c.partition_settle_ms = 60_000);
    establish_peer(&mut n, 1, 2);
    establish_peer(&mut n, 2, 3);
    establish_peer(&mut n, 3, 4);
    n
}

/// Beacons from each `(link, peer)` and a tick at 2 ms: the peers are reachable and visible.
fn show(n: &mut Node, peers: &[(u64, u32)]) {
    for &(link, peer) in peers {
        n.handle(
            t(1),
            bytes(link, &Frame::Digest(Digest::from(peer_beacon(peer, 1, 0)))),
        );
    }
    tick(n, 2);
    let want: Vec<u32> = std::iter::once(1)
        .chain(peers.iter().map(|p| p.1))
        .collect();
    assert_eq!(visible(n), want);
}

// ---- Own messages ----

#[test]
fn own_message_is_delivered_at_once_then_flooded() {
    let mut n = hub1_of_four();
    inject(&mut n, 1, InjectOp::Probe { value: 1 });
    let out = send_msg(&mut n, 20, "hi");
    let Some(Output::Deliver { message, .. }) = out.first() else {
        panic!("Deliver first: {out:?}");
    };
    assert_eq!(message.origin, origin(1));
    assert_eq!(message.msg_seq, 1);
    assert_eq!(
        message.after_seq, 1,
        "depends on the own event created before"
    );
    assert_eq!(message.from, sid(1));
    assert_eq!(message.text, "hi");
    assert_eq!(message.tags.len(), 1);
    // Stamped by the HLC: after the probe (stamped at 10 ms), on this node's clock.
    assert_eq!(message.stamp.origin(), origin(1));
    assert_eq!(message.stamp.wall_ms, T0 + 20);
    assert_eq!(message.msgid(), "1-101-1");
    let frames = sent_frames(&out);
    assert_eq!(
        frames.keys().copied().collect::<Vec<_>>(),
        vec![LinkId(1), LinkId(2), LinkId(3)]
    );
    assert_eq!(frames[&LinkId(1)], vec![Frame::Message(message.clone())]);
    // Not stored: no state change, nothing in the log or the audit.
    assert_eq!(state_changes(&out), vec![]);
    assert_eq!(n.snapshot().log_len, 1);
    assert_eq!(n.audit(0).next, 1);
    // The counter is its own, contiguous from 1.
    let out = send_msg(&mut n, 21, "again");
    assert_eq!(delivered(&out), vec![(1, 2)]);
}

#[test]
fn own_message_without_events_has_no_dependency() {
    let mut n = node(1, 3);
    let out = send_msg(&mut n, 5, "first");
    assert_eq!(out.len(), 1, "no links: only the Deliver");
    let Some(Output::Deliver { message, .. }) = out.first() else {
        panic!("{out:?}");
    };
    assert_eq!(message.after_seq, 0);
}

#[test]
fn echo_of_own_message_is_dropped() {
    let mut n = hub1_of_four();
    let out = send_msg(&mut n, 5, "x");
    let Some(Output::Deliver { message, .. }) = out.first() else {
        panic!("{out:?}");
    };
    let out = recv(&mut n, 6, 1, message);
    assert_eq!(out, vec![]);
}

// ---- Received messages ----

#[test]
fn received_message_is_delivered_and_flooded_except_to_its_source() {
    let mut n = hub1_of_four();
    let out = recv(&mut n, 5, 1, &msg(2, 1, 0));
    assert_eq!(delivered(&out), vec![(2, 1)]);
    assert_eq!(
        message_sends(&out),
        BTreeMap::from([(LinkId(2), vec![(2, 1)]), (LinkId(3), vec![(2, 1)])])
    );
    // The flood precedes the delivery (Deliver comes at the end of `handle`).
    assert!(matches!(out.last(), Some(Output::Deliver { .. })));
    assert_eq!(n.snapshot().log_len, 0, "messages never enter the log");
}

#[test]
fn duplicate_message_is_neither_delivered_nor_flooded() {
    let mut n = hub1_of_four();
    recv(&mut n, 5, 1, &msg(2, 1, 0));
    // Same (origin, msg_seq) via the other path, even with another body.
    let mut again = msg(2, 1, 0);
    again.text = "different".into();
    assert_eq!(recv(&mut n, 6, 2, &again), vec![]);
    assert_eq!(recv(&mut n, 7, 1, &msg(2, 1, 0)), vec![]);
    assert_eq!(n.snapshot().counters.msg_duplicates, 2);
    // A duplicate of a message still waiting for its turn is dropped as well.
    recv(&mut n, 8, 1, &msg(2, 3, 0));
    assert_eq!(recv(&mut n, 9, 2, &msg(2, 3, 0)), vec![]);
    assert_eq!(n.snapshot().counters.msg_duplicates, 3);
}

#[test]
fn messages_are_delivered_fifo_per_origin() {
    let mut n = hub1_of_four();
    assert_eq!(delivered(&recv(&mut n, 5, 1, &msg(2, 1, 0))), vec![(2, 1)]);
    // 3 and 4 before 2: flooded at once, delivered once 2 arrives.
    let out = recv(&mut n, 6, 1, &msg(2, 4, 0));
    assert_eq!(delivered(&out), vec![]);
    assert_eq!(
        message_sends(&out),
        BTreeMap::from([(LinkId(2), vec![(2, 4)]), (LinkId(3), vec![(2, 4)])])
    );
    assert_eq!(delivered(&recv(&mut n, 7, 2, &msg(2, 3, 0))), vec![]);
    let out = recv(&mut n, 8, 2, &msg(2, 2, 0));
    assert_eq!(delivered(&out), vec![(2, 2), (2, 3), (2, 4)]);
}

/// The first message of an origin's stream overtaken on another path by the second: the second is
/// flooded at once but waits, and both are delivered once, in order, when the first arrives.
#[test]
fn a_first_message_overtaken_on_another_path_is_delivered_first() {
    let mut n = hub1_of_four();
    let out = recv(&mut n, 5, 2, &msg(2, 2, 0));
    assert_eq!(delivered(&out), vec![]);
    assert_eq!(
        message_sends(&out),
        BTreeMap::from([(LinkId(1), vec![(2, 2)]), (LinkId(3), vec![(2, 2)])])
    );
    assert_eq!(
        delivered(&recv(&mut n, 6, 1, &msg(2, 1, 0))),
        vec![(2, 1), (2, 2)]
    );
    // The copies over the other path are duplicates, neither delivered nor flooded.
    assert_eq!(recv(&mut n, 7, 2, &msg(2, 1, 0)), vec![]);
    assert_eq!(recv(&mut n, 8, 1, &msg(2, 2, 0)), vec![]);
    assert_eq!(n.snapshot().counters.msg_duplicates, 2);
    assert_eq!(n.snapshot().counters.msg_gaps_skipped, 0);
}

/// A stream first seen in the middle (this node came up after its origin had sent some) waits
/// the gap timeout for what it may have overtaken, then goes on without it.
#[test]
fn a_stream_first_seen_in_the_middle_waits_the_gap_timeout() {
    let mut n = hub1_of_four();
    assert_eq!(delivered(&recv(&mut n, 100, 1, &msg(2, 7, 0))), vec![]);
    assert_eq!(delivered(&recv(&mut n, 150, 1, &msg(2, 8, 0))), vec![]);
    assert_eq!(delivered(&tick(&mut n, 2_000)), vec![]);
    assert_eq!(delivered(&tick(&mut n, 2_100)), vec![(2, 7), (2, 8)]);
    assert_eq!(n.snapshot().counters.msg_gaps_skipped, 1);
    assert_eq!(delivered(&recv(&mut n, 2_200, 2, &msg(2, 6, 0))), vec![]);
    assert_eq!(
        delivered(&recv(&mut n, 2_300, 1, &msg(2, 9, 0))),
        vec![(2, 9)]
    );
}

/// A message in the middle of a stream overtaken on another path waits for nothing but its gap.
#[test]
fn a_middle_message_overtaken_on_another_path_is_delivered_in_order() {
    let mut n = hub1_of_four();
    assert_eq!(delivered(&recv(&mut n, 5, 1, &msg(2, 1, 0))), vec![(2, 1)]);
    assert_eq!(delivered(&recv(&mut n, 6, 2, &msg(2, 3, 0))), vec![]);
    assert_eq!(
        delivered(&recv(&mut n, 7, 1, &msg(2, 2, 0))),
        vec![(2, 2), (2, 3)]
    );
    assert_eq!(recv(&mut n, 8, 2, &msg(2, 2, 0)), vec![]);
    assert_eq!(recv(&mut n, 9, 1, &msg(2, 3, 0)), vec![]);
}

/// Every message of a stream over two paths, each in order but interleaved so that the second
/// path overtakes the first at the start and in the middle: each delivered once, in order.
#[test]
fn a_stream_over_two_paths_is_delivered_once_in_order() {
    let mut n = hub1_of_four();
    let arrivals = [
        (2, 2),
        (2, 3),
        (1, 1),
        (1, 2),
        (2, 5),
        (1, 3),
        (1, 4),
        (2, 4),
        (1, 5),
    ];
    let mut got = Vec::new();
    for (ms, &(link, seq)) in (5..).zip(&arrivals) {
        let out = recv(&mut n, ms, link, &msg(2, seq, 0));
        got.extend(delivered(&out));
    }
    assert_eq!(got, (1..=5).map(|s| (2, s)).collect::<Vec<_>>());
    assert_eq!(n.snapshot().counters.msg_duplicates, 4);
}

#[test]
fn message_is_held_until_its_dependency_is_applied() {
    let mut n = hub1_of_four();
    // hub2 sent it after creating its events 1 and 2.
    let out = recv(&mut n, 5, 1, &msg(2, 1, 2));
    assert_eq!(delivered(&out), vec![]);
    assert_eq!(message_sends(&out).len(), 2, "flooded while held");
    let out = n.handle(t(6), bytes(1, &Frame::Event(probe_event(2, 1, 10))));
    assert_eq!(delivered(&out), vec![]);
    let out = n.handle(t(7), bytes(1, &Frame::Event(probe_event(2, 2, 11))));
    assert_eq!(delivered(&out), vec![(2, 1)]);
    // The client sees the state the message depends on first.
    let kinds: Vec<&str> = out
        .iter()
        .filter_map(|o| match o {
            Output::StateChanged { .. } => Some("state"),
            Output::Deliver { .. } => Some("deliver"),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, ["state", "deliver"]);
}

#[test]
fn message_gap_is_skipped_after_the_gap_timeout() {
    let mut n = hub1_of_four();
    recv(&mut n, 100, 1, &msg(2, 1, 0));
    assert_eq!(delivered(&recv(&mut n, 100, 1, &msg(2, 3, 0))), vec![]);
    // Ticks before the timeout release nothing; the first at or after it skips 2.
    assert_eq!(delivered(&tick(&mut n, 2_000)), vec![]);
    assert_eq!(delivered(&tick(&mut n, 2_100)), vec![(2, 3)]);
    assert_eq!(n.snapshot().counters.msg_gaps_skipped, 1);
    // Message 2 is lost for good.
    assert_eq!(delivered(&recv(&mut n, 2_200, 1, &msg(2, 2, 0))), vec![]);
}

#[test]
fn gap_timeout_is_configurable() {
    let mut n = node_with(1, 3, |c| c.msg_gap_timeout_ms = 300);
    establish_peer(&mut n, 1, 2);
    show(&mut n, &[(1, 2)]);
    recv(&mut n, 100, 1, &msg(2, 1, 0));
    recv(&mut n, 100, 1, &msg(2, 3, 0));
    assert_eq!(delivered(&tick(&mut n, 400)), vec![(2, 3)]);
}

#[test]
fn message_is_dropped_after_the_dependency_timeout() {
    let mut n = hub1_of_four();
    recv(&mut n, 100, 1, &msg(2, 1, 5));
    recv(&mut n, 100, 1, &msg(2, 2, 0));
    assert_eq!(delivered(&tick(&mut n, 10_000)), vec![]);
    // The head is dropped; the one behind it has no dependency.
    assert_eq!(delivered(&tick(&mut n, 10_100)), vec![(2, 2)]);
    assert_eq!(n.snapshot().counters.msg_dep_timeouts, 1);
    // The dependency arriving later changes nothing.
    for seq in 1..=5 {
        let out = n.handle(t(10_200), bytes(1, &Frame::Event(probe_event(2, seq, 1))));
        assert_eq!(delivered(&out), vec![]);
    }
}

#[test]
fn per_origin_cap_drops_the_newest_and_counts_it() {
    let mut n = node_with(1, 3, |c| c.reachability_timeout_ms = 60_000);
    establish_peer(&mut n, 1, 2);
    establish_peer(&mut n, 2, 3);
    show(&mut n, &[(1, 2), (2, 3)]);
    // Every one waits for hub2's event 1, which never comes.
    for seq in 1..=MSG_CAP as u64 {
        recv(&mut n, 5, 1, &msg(2, seq, 1));
    }
    assert_eq!(n.snapshot().counters.msg_overflow, 0);
    let out = recv(&mut n, 6, 1, &msg(2, MSG_CAP as u64 + 1, 0));
    assert_eq!(out, vec![], "dropped: neither delivered nor flooded");
    assert_eq!(n.snapshot().counters.msg_overflow, 1);
    // Another origin has its own budget.
    assert_eq!(delivered(&recv(&mut n, 7, 1, &msg(3, 1, 0))), vec![(3, 1)]);
}

#[test]
fn message_stamp_too_far_in_future_closes_the_link() {
    let mut n = hub1_of_four();
    let mut m = msg(2, 1, 0);
    m.stamp.wall_ms = T0 + 5 + MAX_FUTURE_SKEW_MS + 1;
    let out = recv(&mut n, 5, 1, &m);
    assert_eq!(
        closes(&out),
        vec![(LinkId(1), "stamp too far in future".into())]
    );
    assert_eq!(delivered(&out), vec![]);
    // Exactly at the bound is fine.
    let mut m = msg(3, 1, 0);
    m.stamp.wall_ms = T0 + 5 + MAX_FUTURE_SKEW_MS;
    assert_eq!(delivered(&recv(&mut n, 5, 2, &m)), vec![(3, 1)]);
}

#[test]
fn message_from_unknown_origin_or_with_foreign_stamp_closes_the_link() {
    let mut n = hub1_of_four();
    let mut m = msg(2, 1, 0);
    m.origin.server = ServerId(9);
    m.stamp.server = ServerId(9);
    let out = recv(&mut n, 5, 1, &m);
    assert_eq!(closes(&out), vec![(LinkId(1), "unknown origin".into())]);
    let mut m = msg(3, 1, 0);
    m.stamp.server = ServerId(2);
    let out = recv(&mut n, 5, 2, &m);
    assert_eq!(
        closes(&out),
        vec![(LinkId(2), "stamp origin mismatch".into())]
    );
}

#[test]
fn message_stamp_is_observed_by_the_hlc() {
    let mut n = hub1_of_four();
    let mut m = msg(2, 1, 0);
    m.stamp.wall_ms = T0 + 5_000;
    m.stamp.counter = 7;
    recv(&mut n, 5, 1, &m);
    let ev = created_event(&inject(&mut n, 1, InjectOp::Probe { value: 1 }));
    assert_eq!((ev.stamp.wall_ms, ev.stamp.counter), (T0 + 5_000, 8));
}

#[test]
fn messages_flow_through_a_line_and_are_delivered_once_each() {
    // hub1 - hub2 - hub3 plus the hub1 - hub3 shortcut: every message reaches every node by
    // two paths and is delivered once.
    let mut m = Mesh::new(3, &[(0, 1), (1, 2), (0, 2)]);
    m.run();
    // Beacons, then a tick: every node shows the others.
    for ms in [5, 10] {
        for i in 0..3 {
            let out = tick(&mut m.nodes[i], ms);
            m.absorb(i, out);
        }
        m.run();
    }
    for k in 0..3 {
        let out = send_msg(&mut m.nodes[0], 30 + k, "x");
        m.absorb(0, out);
    }
    m.run();
    for (i, d) in m.delivered.iter().enumerate() {
        let ids: Vec<String> = d.iter().map(Message::msgid).collect();
        assert_eq!(ids, ["1-101-1", "1-101-2", "1-101-3"], "node {i}");
    }
}

// ---- Bounds ----

/// `count` tags whose keys and values together take `bytes` bytes.
fn tags_of(count: usize, bytes: usize) -> BTreeMap<String, String> {
    let mut tags: BTreeMap<String, String> = (0..count)
        .map(|i| (format!("+t{i:03}"), String::new()))
        .collect();
    let used: usize = tags.keys().map(String::len).sum();
    let first = tags.values_mut().next().expect("a tag");
    *first = "v".repeat(bytes - used);
    tags
}

#[test]
fn received_message_over_the_text_limit_closes_the_link() {
    let mut n = hub1_of_four();
    let mut m = msg(2, 1, 0);
    m.text = "x".repeat(MAX_MSG_TEXT_BYTES);
    assert_eq!(delivered(&recv(&mut n, 5, 1, &m)), vec![(2, 1)]);
    let mut m = msg(2, 2, 0);
    m.text = "x".repeat(MAX_MSG_TEXT_BYTES + 1);
    let out = recv(&mut n, 6, 1, &m);
    assert_eq!(closes(&out), vec![(LinkId(1), "message too large".into())]);
    assert_eq!(
        (delivered(&out), message_sends(&out)),
        (vec![], BTreeMap::new())
    );
}

#[test]
fn received_message_over_the_tag_limits_closes_the_link() {
    let mut n = hub1_of_four();
    let mut m = msg(2, 1, 0);
    m.tags = tags_of(MAX_MSG_TAGS, MAX_MSG_TAG_BYTES);
    assert_eq!(delivered(&recv(&mut n, 5, 1, &m)), vec![(2, 1)]);
    // One byte too many.
    let mut m = msg(2, 2, 0);
    m.tags = tags_of(1, MAX_MSG_TAG_BYTES + 1);
    let out = recv(&mut n, 6, 1, &m);
    assert_eq!(closes(&out), vec![(LinkId(1), "message too large".into())]);
    // One tag too many, however small.
    let mut m = msg(3, 1, 0);
    m.tags = tags_of(MAX_MSG_TAGS + 1, 5 * (MAX_MSG_TAGS + 1));
    let out = recv(&mut n, 7, 2, &m);
    assert_eq!(closes(&out), vec![(LinkId(2), "message too large".into())]);
}

#[test]
fn received_message_with_seq_u64_max_closes_the_link() {
    let mut n = hub1_of_four();
    let mut m = msg(2, 1, 0);
    m.msg_seq = u64::MAX;
    let out = recv(&mut n, 5, 1, &m);
    assert_eq!(closes(&out), vec![(LinkId(1), "bad msg_seq".into())]);
    assert_eq!(delivered(&out), vec![]);
}

#[test]
fn received_message_beyond_the_window_is_dropped_and_counted() {
    let mut n = hub1_of_four();
    recv(&mut n, 5, 1, &msg(2, 1, 0));
    let out = recv(&mut n, 6, 1, &msg(2, 2 + MSG_CAP as u64, 0));
    assert_eq!(out, vec![], "neither delivered, flooded nor closed");
    assert_eq!(n.snapshot().counters.msg_out_of_window, 1);
}

#[test]
fn stream_of_an_origin_that_became_unreachable_restarts_after_the_heal() {
    let mut n = hub1_of_four_unheard();
    n.msgbuf = MsgBuf::with_cap(4);
    n.handle(
        t(5),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 1, 0)))),
    );
    tick(&mut n, 5);
    assert_eq!(delivered(&recv(&mut n, 5, 1, &msg(2, 1, 0))), vec![(2, 1)]);
    tick(&mut n, 500);
    assert_eq!(reachable(&n), vec![1, 2]);
    // Split: hub2 sends 4 or more messages this node never sees. While hub2 is reachable, a
    // message past them is outside the window.
    assert_eq!(recv(&mut n, 600, 2, &msg(2, 20, 0)), vec![]);
    assert_eq!(n.snapshot().counters.msg_out_of_window, 1);
    // hub2 falls silent past the reachability timeout: its idle stream is forgotten.
    tick(&mut n, 2_600);
    assert_eq!(reachable(&n), vec![1]);
    // Heal. A message delivered before the split, flooded again late: not delivered twice.
    n.handle(
        t(2_700),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 2, 0)))),
    );
    assert_eq!(recv(&mut n, 2_700, 1, &msg(2, 1, 0)), vec![]);
    assert_eq!(n.snapshot().counters.msg_duplicates, 1);
    // hub2's later messages flow again, however far ahead, once hub2 is visible again (its
    // messages wait for this node's tick instead of being dropped as split-hidden) and the gap
    // timeout has passed for the messages the first one may have overtaken (up to `cap` below
    // it); one of those that does arrive comes first. hub2 is shown to clients but not visible
    // here until the tick at 2.9 s, so its messages are held until then and the gap timeout
    // counts from there.
    assert_eq!(delivered(&recv(&mut n, 2_800, 1, &msg(2, 21, 0))), vec![]);
    assert_eq!(delivered(&recv(&mut n, 2_850, 2, &msg(2, 20, 0))), vec![]);
    assert_eq!(delivered(&tick(&mut n, 2_900)), vec![]);
    n.handle(
        t(4_700),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 3, 0)))),
    );
    assert_eq!(delivered(&tick(&mut n, 4_899)), vec![]);
    assert_eq!(delivered(&tick(&mut n, 4_900)), vec![(2, 20), (2, 21)]);
    assert_eq!(
        delivered(&recv(&mut n, 4_950, 1, &msg(2, 22, 0))),
        vec![(2, 22)]
    );
    assert_eq!(n.snapshot().counters.msg_out_of_window, 1);
}

#[test]
fn oversize_own_message_is_dropped_and_counted() {
    let mut n = hub1_of_four_unheard();
    let out = send_msg(&mut n, 5, &"x".repeat(MAX_MSG_TEXT_BYTES + 1));
    assert_eq!(out, vec![], "neither delivered nor flooded");
    let out = n.handle(
        t(6),
        Input::SendMessage {
            from: sid(1),
            target: MsgTarget::Channel("#c".into()),
            kind: MsgKind::Tagmsg,
            text: String::new(),
            tags: tags_of(MAX_MSG_TAGS + 1, 5 * (MAX_MSG_TAGS + 1)),
        },
    );
    assert_eq!(out, vec![]);
    assert_eq!(n.snapshot().counters.msg_local_dropped, 2);
    // The dropped ones used no msg_seq.
    assert_eq!(delivered(&send_msg(&mut n, 7, "ok")), vec![(1, 1)]);
}

/// hub2 restarted: a Hello of its next incarnation on a new link `link`.
fn hub2_restarts(n: &mut Node, ms: u64, link: u64) {
    n.up_with_preamble(t(ms), LinkId(link), ServerId(2));
    let hello = Hello {
        incarnation: Incarnation(origin(2).incarnation.0 + 1),
        ..peer_hello(2)
    };
    n.handle(t(ms), bytes(link, &Frame::Hello(hello)));
}

#[test]
fn messages_of_an_older_incarnation_are_pruned_and_refused() {
    let mut n = hub1_of_four();
    // Held behind hub2's event 1, which never comes.
    recv(&mut n, 5, 1, &msg(2, 1, 1));
    recv(&mut n, 5, 1, &msg(3, 1, 1));
    assert_eq!(n.msgbuf.origins(), BTreeSet::from([origin(2), origin(3)]));
    hub2_restarts(&mut n, 10, 9);
    tick(&mut n, 500);
    assert_eq!(n.msgbuf.origins(), BTreeSet::from([origin(3)]));
    assert_eq!(n.snapshot().counters.msg_stale, 1);
    // Late messages of the old incarnation: dropped, not flooded, the link stays up.
    let out = recv(&mut n, 600, 1, &msg(2, 2, 0));
    assert_eq!(out, vec![]);
    assert_eq!(n.snapshot().counters.msg_stale, 2);
    assert_eq!(n.msgbuf.origins(), BTreeSet::from([origin(3)]));
    // The new incarnation's messages flow, once it is heard and visible.
    let mut m = msg(2, 1, 0);
    m.origin.incarnation.0 += 1;
    m.stamp.incarnation = m.origin.incarnation;
    let mut b = peer_beacon(2, 1, 0);
    b.origin = m.origin;
    b.hlc.incarnation = m.origin.incarnation;
    n.handle(t(650), bytes(9, &Frame::Digest(Digest::from(b))));
    tick(&mut n, 660);
    assert_eq!(delivered(&recv(&mut n, 700, 1, &m)), vec![(2, 1)]);
}

/// M2: a beacon relayed by a peer cannot raise another server's incarnation. Before the fix a
/// single `Beacon{origin: (hub2, u64::MAX)}` from hub3 made hub2's real messages stale and its
/// real origin a dead incarnation (restart detection then excluded it). Such an incarnation is
/// now implausible (see below); this one is plausible (at most its stamp's `wall_ms`).
#[test]
fn forged_beacon_of_a_newer_incarnation_leaves_the_server_current() {
    let mut n = hub1_of_four();
    let forged_origin = OriginId {
        server: ServerId(2),
        incarnation: Incarnation(T0 + 5),
    };
    let forged = Beacon {
        origin: forged_origin,
        hlc: Stamp {
            server: ServerId(2),
            incarnation: Incarnation(T0 + 5),
            ..stamp_of(2, T0 + 5, 0)
        },
        frontier: Stamp::ZERO,
        ..peer_beacon(2, 1, 0)
    };
    let out = n.handle(t(5), bytes(2, &Frame::Digest(Digest::from(forged))));
    assert_eq!(out, vec![], "dropped: not forwarded, link kept");
    assert_eq!(n.liveness.current_origin(ServerId(2)), Some(origin(2)));
    assert_eq!(delivered(&recv(&mut n, 10, 1, &msg(2, 1, 0))), vec![(2, 1)]);
    assert_eq!(n.snapshot().counters.msg_stale, 0);
    // hub2's real event is not taken for a dead incarnation's.
    n.handle(t(20), bytes(1, &Frame::Event(probe_event(2, 1, 1))));
    let out = tick(&mut n, 500);
    let restarts: Vec<Event> = out
        .iter()
        .filter_map(|o| match o {
            Output::Created { event, .. } => Some(event.clone()),
            _ => None,
        })
        .filter(|e| {
            matches!(
                e.payload,
                Payload::ServerRestarted { .. } | Payload::Exclude { .. }
            )
        })
        .collect();
    assert_eq!(restarts, vec![]);
}

/// H1 (a): an incarnation is a start time in ms, so it is never above the origin's own stamps.
/// A message (like an event or beacon) claiming one is refused and its link closed.
#[test]
fn message_of_an_implausible_incarnation_closes_its_link() {
    let mut n = hub1_of_four();
    let mut m = msg(2, 1, 0);
    m.origin.incarnation = Incarnation(m.stamp.wall_ms + 1);
    m.stamp.incarnation = m.origin.incarnation;
    let out = recv(&mut n, 5, 2, &m);
    assert_eq!(
        closes(&out),
        vec![(LinkId(2), "implausible incarnation".into())]
    );
    assert_eq!(delivered(&out), vec![]);
}

#[test]
fn messages_of_an_older_own_incarnation_are_refused() {
    let mut n = hub1_of_four();
    let mut m = msg(1, 1, 0);
    m.origin.incarnation.0 -= 1;
    m.stamp.incarnation = m.origin.incarnation;
    assert_eq!(recv(&mut n, 5, 1, &m), vec![]);
    assert_eq!(n.snapshot().counters.msg_stale, 1);
}

// ---- Majority ----

#[test]
fn majority_needs_more_than_half_the_votes() {
    let mut m = Mesh::new(3, &[(0, 1), (1, 2)]);
    m.run();
    // Before any beacon only self is reachable: 1 of 3.
    assert!(!m.nodes[0].snapshot().majority);
    assert!(!m.nodes[0].majority());
    // The first round of beacons is heard at the second tick.
    m.tick_all(500);
    m.tick_all(1_000);
    assert!(
        m.nodes
            .iter()
            .all(|n| n.snapshot().majority && n.majority())
    );
    // hub3 cut off: hub1 and hub2 keep 2 of 3, hub3 alone has 1.
    m.block(1, 2);
    for k in 3..=9 {
        m.tick_all(k * 500);
    }
    assert!(m.nodes[0].majority() && m.nodes[1].majority());
    assert!(!m.nodes[2].majority());
    assert!(!m.nodes[2].snapshot().majority);
}

#[test]
fn majority_uses_configured_votes() {
    // hub1 carries 3 votes, hub2 and hub3 one each, leaf 101 two: total 7.
    let mut net = network(3);
    net.members[0].votes = Some(3);
    net.members.push(Member {
        name: "leaf1".into(),
        id: ServerId(101),
        role: Role::Leaf,
        address: Some("leaf1:7000".into()),
        cert_sha256: vec!["0".repeat(64)],
        key_sha256: Vec::new(),
        votes: Some(2),
        client_address: None,
    });
    net.links.push(LinkSpec {
        a: "hub1".into(),
        b: "leaf1".into(),
    });
    let mut m = Mesh::with_network(&net, &[(0, 1), (1, 2), (0, 3)], |_| {});
    m.run();
    // The first round of beacons is heard at the second tick.
    m.tick_all(500);
    m.tick_all(1_000);
    assert!(m.nodes.iter().all(Node::majority));
    // {hub1, leaf1} = 5 of 7 against {hub2, hub3} = 2 of 7.
    m.block(0, 1);
    for k in 3..=9 {
        m.tick_all(k * 500);
    }
    let maj: Vec<bool> = m.nodes.iter().map(Node::majority).collect();
    assert_eq!(maj, [true, false, false, true]);
    // The Hello carries the weighted reachable votes.
    let hello = m.nodes[0].hello();
    assert_eq!((hello.votes, hello.lowest_hub), (5, ServerId(1)));
}

// ---- Visibility ----

#[test]
fn visible_starts_as_self_and_follows_beacons() {
    let mut n = node(1, 3);
    assert_eq!(visible(&n), vec![1]);
    assert_eq!(n.visible(), &BTreeSet::from([ServerId(1)]));
    establish(&mut n, 1, 2);
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 1, 0)))),
    );
    // Recomputed at the tick only.
    assert_eq!(visible(&n), vec![1]);
    let out = tick(&mut n, 500);
    assert_eq!(visibility_changes(&out), vec![vec![1, 2]]);
    assert_eq!(visible(&n), vec![1, 2]);
    assert_eq!(n.visibility_epoch(), 1);
    // No change, no output.
    n.handle(
        t(600),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 2, 0)))),
    );
    assert_eq!(
        visibility_changes(&tick(&mut n, 1_000)),
        Vec::<Vec<u32>>::new()
    );
    assert_eq!(n.visibility_epoch(), 1);
    // Silent past the reachability timeout: hidden again.
    let out = tick(&mut n, 2_700);
    assert_eq!(visibility_changes(&out), vec![vec![1]]);
    assert_eq!(n.visibility_epoch(), 2);
}

#[test]
fn healed_server_stays_hidden_until_its_backlog_is_replayed() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    // hub2 has created 3 events this node does not hold yet.
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 1, 3)))),
    );
    let out = tick(&mut n, 500);
    assert_eq!(visibility_changes(&out), Vec::<Vec<u32>>::new());
    assert_eq!(reachable(&n), vec![1, 2]);
    assert_eq!(visible(&n), vec![1]);
    for seq in 1..=2 {
        n.handle(t(600), bytes(1, &Frame::Event(probe_event(2, seq, seq))));
    }
    assert_eq!(
        visibility_changes(&tick(&mut n, 1_000)),
        Vec::<Vec<u32>>::new()
    );
    n.handle(t(1_100), bytes(1, &Frame::Event(probe_event(2, 3, 3))));
    assert_eq!(visibility_changes(&tick(&mut n, 1_500)), vec![vec![1, 2]]);
    // Once visible, a newer beacon announcing more events does not hide it.
    n.handle(
        t(1_600),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 2, 9)))),
    );
    assert_eq!(
        visibility_changes(&tick(&mut n, 2_000)),
        Vec::<Vec<u32>>::new()
    );
    assert_eq!(visible(&n), vec![1, 2]);
}

#[test]
fn split_hides_and_heal_shows_after_catch_up() {
    let mut m = Mesh::new(3, &[(0, 1), (1, 2)]);
    m.run();
    m.tick_all(500);
    m.tick_all(1_000);
    assert_eq!(visible(&m.nodes[0]), vec![1, 2, 3]);
    m.block(1, 2);
    // hub3 creates events during the split.
    let out = inject(&mut m.nodes[2], 1, InjectOp::Probe { value: 33 });
    m.absorb(2, out);
    m.run();
    for k in 3..=9 {
        m.tick_all(k * 500);
    }
    assert_eq!(visible(&m.nodes[0]), vec![1, 2]);
    assert_eq!(visible(&m.nodes[2]), vec![3]);
    // Heal: the beacons and the replay arrive; hub3 becomes visible with its event held.
    m.blocked.clear();
    m.disconnect(1, 2);
    m.connect(1, 2);
    m.run();
    for k in 10..=13 {
        m.tick_all(k * 500);
    }
    for (i, n) in m.nodes.iter().enumerate() {
        assert_eq!(visible(n), vec![1, 2, 3], "node {i}");
    }
    assert!(
        m.nodes[0]
            .snapshot()
            .state
            .probes
            .contains(&(origin(3), 33))
    );
}

// ---- StateChanged ----

#[test]
fn state_changed_lists_inserted_events_and_skips_duplicates() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let e = probe_event(2, 1, 5);
    let out = n.handle(t(5), bytes(1, &Frame::Event(e.clone())));
    assert_eq!(state_changes(&out), vec![(vec![(origin(2), 1)], false)]);
    assert!(matches!(out.last(), Some(Output::StateChanged { .. })));
    // A duplicate: nothing changed.
    let out = n.handle(t(6), bytes(2, &Frame::Event(e)));
    assert_eq!(state_changes(&out), vec![]);
    // A batch released by a gap fill: one StateChanged, insertion order.
    n.handle(t(7), bytes(1, &Frame::Event(probe_event(2, 3, 7))));
    let out = n.handle(t(8), bytes(1, &Frame::Event(probe_event(2, 2, 6))));
    assert_eq!(
        state_changes(&out),
        vec![(vec![(origin(2), 2), (origin(2), 3)], false)]
    );
    // A tick with no insert reports nothing.
    assert_eq!(state_changes(&tick(&mut n, 500)), vec![]);
}

#[test]
fn state_changed_is_full_on_rewind() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    n.handle(t(50), bytes(1, &Frame::Event(event_at(2, 1, 40))));
    // hub3's event sorts before hub2's: the log rewinds.
    let out = n.handle(t(51), bytes(2, &Frame::Event(event_at(3, 1, 30))));
    assert_eq!(state_changes(&out), vec![(vec![(origin(3), 1)], true)]);
    assert_eq!(n.snapshot().counters.rewinds, 1);
}

#[test]
fn state_changed_is_full_on_a_rebuild_from_history() {
    // As `rebase::base_conflict_rebuilds_locally_without_peer`: the Exclude conflicts with the
    // compacted base and the log is rebuilt (a snapshot load). The Exclude's own outcome was
    // BaseConflict, so it is not listed.
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    feed_at(&mut n, 2, 3, &[10, 20, 30]);
    n.log.compact(event_at(3, 3, 30).stamp, true);
    let x = exclude_event(2, 1, 50, origin(3), 1);
    let out = n.handle(t(60), bytes(1, &Frame::Event(x)));
    assert_eq!(n.snapshot().counters.history_rebuilds, 1);
    assert_eq!(state_changes(&out), vec![(vec![], true)]);
}

/// `in_order` of each `StateChanged` in `out`.
fn in_order(out: &[Output]) -> Vec<bool> {
    out.iter()
        .filter_map(|o| match o {
            Output::StateChanged { in_order, .. } => Some(*in_order),
            _ => None,
        })
        .collect()
}

#[test]
fn state_changed_is_in_order_only_when_each_event_applied_at_the_end() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let out = n.handle(t(50), bytes(1, &Frame::Event(event_at(2, 1, 40))));
    assert_eq!(in_order(&out), [true]);
    // Two events of one read, applied in turn at the end of the log.
    let mut data = Frame::Event(event_at(2, 2, 41)).encode();
    data.extend(Frame::Event(event_at(2, 3, 42)).encode());
    let out = n.handle(
        t(51),
        Input::Bytes {
            link: LinkId(1),
            data,
        },
    );
    assert_eq!(
        state_changes(&out),
        vec![(vec![(origin(2), 2), (origin(2), 3)], false)]
    );
    assert_eq!(in_order(&out), [true]);
    // hub3's event sorts before hub2's: the log rewinds.
    let out = n.handle(t(52), bytes(2, &Frame::Event(event_at(3, 1, 30))));
    assert_eq!(in_order(&out), [false]);
}

#[test]
fn state_changed_is_full_when_the_phase_changes() {
    // A joining node that catches up with a ready peer becomes Ready in the same call.
    let cfg = NodeConfig::with_defaults("hub1", ServerId(1), network(2));
    let (mut n, _) = Node::new(cfg, Incarnation(101), t(0));
    n.up_with_preamble(t(1), LinkId(1), ServerId(2));
    let hello = Hello {
        seq_vector: BTreeMap::from([(origin(2), 1)]),
        ..peer_hello(2)
    };
    n.handle(t(2), bytes(1, &Frame::Hello(hello)));
    assert_eq!(n.phase, Phase::Joining);
    let out = n.handle(t(3), bytes(1, &Frame::Event(probe_event(2, 1, 5))));
    assert_eq!(n.phase, Phase::Ready);
    assert_eq!(state_changes(&out), vec![(vec![(origin(2), 1)], true)]);
}

#[test]
fn own_events_are_reported_too() {
    let mut n = node(1, 3);
    let out = inject(&mut n, 1, InjectOp::Probe { value: 1 });
    assert_eq!(state_changes(&out), vec![(vec![(origin(1), 1)], false)]);
    // Refused injections change nothing.
    let mut j = node(1, 3);
    j.halted = Some("test".into());
    assert_eq!(
        state_changes(&inject(&mut j, 1, InjectOp::Probe { value: 1 })),
        vec![]
    );
}

// ---- settling ----

#[test]
fn settling_while_a_visible_servers_events_are_unplaced() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    n.handle(
        t(100),
        bytes(1, &Frame::Digest(Digest::from(peer_beacon(2, 1, 0)))),
    );
    tick(&mut n, 500);
    assert_eq!(visible(&n), vec![1, 2]);
    assert!(!n.settling());
    // hub3 excluded hub2 at cutoff 0: hub2's next event is unplaced.
    n.handle(
        t(600),
        bytes(2, &Frame::Event(exclude_event(3, 1, 550, origin(2), 0))),
    );
    assert!(!n.settling(), "nothing unplaced yet");
    n.handle(t(610), bytes(1, &Frame::Event(event_at(2, 1, 560))));
    assert_eq!(n.snapshot().unplaced, BTreeMap::from([(origin(2), 1)]));
    assert!(n.settling());
    // Not settling for a hidden server: hub2 drops out of the visible set.
    tick(&mut n, 3_000);
    assert_eq!(visible(&n), vec![1]);
    assert!(!n.settling());
}

#[test]
fn settling_while_a_readmit_stalls() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    n.handle(
        t(600),
        bytes(2, &Frame::Event(exclude_event(3, 1, 550, origin(2), 0))),
    );
    let readmit = Event {
        payload: Payload::Readmit {
            origin: origin(2),
            from_seq: 1,
            to_seq: 1,
        },
        ..event_at(3, 2, 570)
    };
    n.handle(t(610), bytes(2, &Frame::Event(readmit)));
    assert!(n.snapshot().stalled);
    assert!(n.settling());
    n.handle(t(620), bytes(1, &Frame::Event(event_at(2, 1, 560))));
    assert!(!n.snapshot().stalled);
    assert!(!n.settling());
}
