//! Message stream positions (frame kind 14, protocol 3; `msgbuf.rs`, "Peer positions"): a node that starts while the
//! mesh is running gets each origin's next message at once when its links speak protocol 3, instead of after the gap
//! timeout it waits over protocol 2 or below.

use super::*;
use crate::frame::{MsgPositions, ProtocolVersion};
use crate::io::{Message, MsgKind, MsgTarget};

/// A build that speaks protocols 1 and 2 only.
const V2_BUILD: ProtocolRange = ProtocolRange {
    min: ProtocolVersion::V1,
    max: ProtocolVersion::V2,
};

/// Ticks every node every 500 ms from `from` to `to`.
fn tick_to(m: &mut Mesh, from: u64, to: u64) {
    let mut ms = from;
    while ms <= to {
        m.tick_all(ms);
        ms += 500;
    }
}

/// Node `at` sends a channel message at `ms`, and the mesh delivers until quiet.
fn send(m: &mut Mesh, at: usize, ms: u64) {
    m.now_ms = ms;
    let out = m.nodes[at].handle(
        t(ms),
        Input::SendMessage {
            from: SessionId(u128::from(m.ids[at].0)),
            target: MsgTarget::Channel("#c".into()),
            kind: MsgKind::Privmsg,
            text: format!("at {ms}"),
            tags: BTreeMap::new(),
        },
    );
    m.absorb(at, out);
    m.run();
}

/// `(server, msg_seq)` of every message node `at` delivered.
fn delivered(m: &Mesh, at: usize) -> Vec<(u32, u64)> {
    m.delivered[at]
        .iter()
        .map(|d| (d.origin.server.0, d.msg_seq))
        .collect()
}

/// hub2 and hub3 linked, hub2 having sent three messages; then hub1, on a build speaking `hub1`, starts, links to
/// both and joins, with hub3 speaking `hub3`. Returns the mesh at 10 s, every server visible everywhere.
fn joined(hub1: ProtocolRange, hub3: ProtocolRange) -> Mesh {
    let mut m = Mesh::new(3, &[]);
    m.nodes[2].set_protocols(hub3);
    m.connect(1, 2);
    m.run();
    tick_to(&mut m, 500, 2_500);
    for ms in [2_600, 2_700, 2_800] {
        send(&mut m, 1, ms);
    }
    assert_eq!(delivered(&m, 2), [(2, 1), (2, 2), (2, 3)]);
    // hub1 starts now, joining the running mesh.
    let cfg = NodeConfig::with_defaults("hub1", ServerId(1), network(3));
    m.nodes[0] = Node::new(cfg, Incarnation(101), t(3_000)).0;
    m.nodes[0].set_protocols(hub1);
    m.now_ms = 3_000;
    m.connect(0, 1);
    m.connect(0, 2);
    m.run();
    // hub2 and hub3 partitioned hub1 off while it was not running; it is visible everywhere once they heal.
    tick_to(&mut m, 3_000, 10_000);
    assert!(m.closed.is_empty(), "{:?}", m.closed);
    for n in &m.nodes {
        assert_eq!(reachable(n), [1, 2, 3]);
        assert_eq!(visible_of(n), [1, 2, 3]);
    }
    assert_eq!(delivered(&m, 0), [], "hub1 came up after them");
    m
}

fn visible_of(n: &Node) -> Vec<u32> {
    n.snapshot().visible.iter().map(|s| s.0).collect()
}

/// The positions node `at` holds from its link to node `peer`.
fn positions_from(m: &Mesh, at: usize, peer: usize) -> Option<MsgPositions> {
    m.nodes[at]
        .links
        .values()
        .find(|l| l.peer == m.ids[peer])
        .and_then(|l| l.msg_positions.clone())
}

/// A node that starts while hub2 is talking delivers hub2's next message at once over protocol 3: both its peers
/// told it they relay nothing of hub2 below 4 (hub2 its own next `msg_seq`, hub3 its stream's `next`).
#[test]
fn a_fresh_node_gets_the_next_message_at_once_over_protocol_3() {
    let mut m = joined(ProtocolRange::BUILD, ProtocolRange::BUILD);
    let hub2 = m.nodes[1].origin();
    let from_hub2 = positions_from(&m, 0, 1).expect("hub2's positions");
    assert_eq!(from_hub2.get(hub2), Some(4));
    let from_hub3 = positions_from(&m, 0, 2).expect("hub3's positions");
    assert_eq!(from_hub3.get(hub2), Some(4));
    send(&mut m, 1, 10_100);
    assert_eq!(delivered(&m, 0), [(2, 4)], "released without waiting");
    send(&mut m, 1, 10_200);
    assert_eq!(delivered(&m, 0), [(2, 4), (2, 5)]);
    tick_to(&mut m, 10_500, 14_000);
    assert_eq!(delivered(&m, 0), [(2, 4), (2, 5)]);
    assert_eq!(m.nodes[0].snapshot().counters.msg_gaps_skipped, 0);
}

/// The same over protocol 2: no positions, so the next message waits the gap timeout for the three it may have
/// overtaken, then goes on without them.
#[test]
fn a_fresh_node_waits_the_gap_for_the_next_message_over_protocol_2() {
    let mut m = joined(V2_BUILD, ProtocolRange::BUILD);
    assert_eq!(positions_from(&m, 0, 1), None);
    assert_eq!(positions_from(&m, 0, 2), None);
    send(&mut m, 1, 10_100);
    assert_eq!(delivered(&m, 0), []);
    tick_to(&mut m, 10_500, 12_000);
    assert_eq!(delivered(&m, 0), [], "within the gap timeout");
    tick_to(&mut m, 12_500, 12_500);
    assert_eq!(delivered(&m, 0), [(2, 4)]);
    assert_eq!(m.nodes[0].snapshot().counters.msg_gaps_skipped, 1);
}

/// One link without positions is enough to wait: hub1 speaks protocol 3 with hub2 but only 2 with hub3, which might
/// still relay anything of hub2's.
#[test]
fn one_link_below_protocol_3_keeps_the_wait() {
    let mut m = joined(ProtocolRange::BUILD, V2_BUILD);
    assert!(positions_from(&m, 0, 1).is_some());
    assert_eq!(positions_from(&m, 0, 2), None);
    send(&mut m, 1, 10_100);
    assert_eq!(delivered(&m, 0), []);
    tick_to(&mut m, 10_500, 12_500);
    assert_eq!(delivered(&m, 0), [(2, 4)]);
}

/// A link that moves up to protocol 3 in-band (both ends hot upgraded) gets both ends' positions right after the
/// switch, as a link negotiated at 3 does once the Hellos crossed.
#[test]
fn a_link_moving_up_to_protocol_3_carries_the_positions() {
    let mut m = Mesh::new(2, &[]);
    for n in &mut m.nodes {
        n.set_protocols(V2_BUILD);
    }
    m.connect(0, 1);
    m.run();
    tick_to(&mut m, 500, 2_000);
    send(&mut m, 1, 2_100);
    assert_eq!(m.kinds_in[0].get(&14), None);
    for n in &mut m.nodes {
        n.set_protocols(ProtocolRange::BUILD);
    }
    tick_to(&mut m, 2_500, 5_000);
    assert!(m.closed.is_empty(), "{:?}", m.closed);
    for (at, peer) in [(0, 1), (1, 0)] {
        assert_eq!(m.kinds_in[at].get(&14), Some(&1), "at hub{}", at + 1);
        let link = m.nodes[at].snapshot().links[0].clone();
        assert_eq!(link.protocol, Some(ProtocolVersion::V3.0));
        let own = m.nodes[peer].origin();
        let next = if peer == 1 { 2 } else { 1 };
        assert_eq!(
            positions_from(&m, at, peer).and_then(|p| p.get(own)),
            Some(next)
        );
    }
    // hub1's stream of hub2 is in its own positions now.
    let hub2 = m.nodes[1].origin();
    assert_eq!(positions_from(&m, 1, 0).and_then(|p| p.get(hub2)), Some(2));
}

/// The positions a node sends: its own next `msg_seq`, and its stream of every current origin; an origin older than
/// its server's current incarnation is left out.
#[test]
fn positions_name_the_own_origin_and_the_current_streams() {
    let mut m = Mesh::new(3, &[]);
    m.connect(0, 1);
    m.connect(1, 2);
    m.run();
    tick_to(&mut m, 500, 2_500);
    send(&mut m, 0, 2_600);
    send(&mut m, 2, 2_700);
    send(&mut m, 2, 2_800);
    let p = m.nodes[1].msg_positions();
    let want: Vec<(OriginId, u64)> = vec![
        (m.nodes[0].origin(), 2),
        (m.nodes[1].origin(), 1),
        (m.nodes[2].origin(), 3),
    ];
    assert_eq!(
        p.entries()
            .iter()
            .map(|e| (e.origin, e.next))
            .collect::<Vec<_>>(),
        want
    );
}

/// Positions that come after the first message (a link established while its peer's positions are still on the way
/// counts as one without) end the wait as soon as they arrive.
#[test]
fn positions_arriving_after_the_first_message_end_its_wait() {
    let mut n = node_with(1, 3, |c| c.reachability_timeout_ms = 60_000);
    for (link, peer) in [(1, 2), (2, 3)] {
        n.up_with_preamble(t(1), LinkId(link), ServerId(peer));
        n.handle(t(1), bytes(link, &Frame::Hello(peer_hello(peer))));
        n.handle(
            t(1),
            bytes(link, &Frame::Digest(Digest::from(peer_beacon(peer, 1, 0)))),
        );
    }
    tick(&mut n, 2);
    assert_eq!(n.snapshot().visible.len(), 3);
    let hub2 = origin(2);
    let at = |next| {
        Frame::MsgPositions(MsgPositions::new([crate::frame::MsgPosition {
            origin: hub2,
            next,
        }]))
    };
    n.handle(t(3), bytes(2, &at(7)));
    let m = Message {
        origin: hub2,
        msg_seq: 7,
        stamp: stamp_of(2, T0 + 5, 7),
        after_seq: 0,
        from: sid(2),
        target: MsgTarget::Channel("#c".into()),
        kind: MsgKind::Privmsg,
        text: "seven".into(),
        tags: BTreeMap::new(),
    };
    let delivered = |out: &[Output]| {
        out.iter()
            .filter(|o| matches!(o, Output::Deliver { .. }))
            .count()
    };
    // hub2's positions are not in yet: 7 waits for what hub2 might still relay.
    assert_eq!(delivered(&n.handle(t(4), bytes(2, &Frame::Message(m)))), 0);
    assert_eq!(delivered(&n.handle(t(5), bytes(1, &at(7)))), 1);
    assert_eq!(n.snapshot().counters.msg_gaps_skipped, 0);
}
