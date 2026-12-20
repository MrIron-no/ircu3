//! The wall message kinds and the broadcast target: WALLCHOPS, WALLVOICES, WALLOPS and WALLUSERS ride the client
//! message path (off the log); and the directed target.

use crate::io::{MsgKind, MsgTarget};

use super::*;

fn send_kind(n: &mut Node, ms: u64, kind: MsgKind, target: MsgTarget) -> Vec<Output> {
    n.handle(
        t(ms),
        Input::SendMessage {
            from: sid(1),
            target,
            kind,
            text: "hear ye".into(),
            tags: BTreeMap::new(),
        },
    )
}

fn delivered(out: &[Output]) -> Vec<(u32, u64)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Deliver { message, .. } => Some((message.origin.server.0, message.msg_seq)),
            _ => None,
        })
        .collect()
}

/// Links that got a message frame.
fn message_links(out: &[Output]) -> Vec<LinkId> {
    sent_frames(out)
        .into_iter()
        .filter(|(_, fs)| fs.iter().any(|f| matches!(f, Frame::Message(_))))
        .map(|(l, _)| l)
        .collect()
}

fn wall_shapes() -> [(MsgKind, MsgTarget); 4] {
    [
        (MsgKind::Wallchops, MsgTarget::Channel("#c".into())),
        (MsgKind::Wallvoices, MsgTarget::Channel("#c".into())),
        (MsgKind::Wallops, MsgTarget::Broadcast),
        (MsgKind::Wallusers, MsgTarget::Broadcast),
    ]
}

/// LinkUp to `peer` on `link`, then its Hello.
fn establish_peer(n: &mut Node, link: u64, peer: u32) {
    n.up_with_preamble(t(1), LinkId(link), ServerId(peer));
    n.handle(t(1), bytes(link, &Frame::Hello(peer_hello(peer))));
}

#[test]
fn wall_kinds_reach_every_node() {
    let mut m = super::parity::parity_mesh();
    for (kind, target) in wall_shapes() {
        let out = send_kind(&mut m.nodes[0], 3_200, kind, target.clone());
        m.absorb(0, out);
        m.run();
        for (i, got) in m.delivered.iter().enumerate() {
            let last = got.last().expect("delivered");
            assert_eq!((last.kind, &last.target), (kind, &target), "node {i}");
        }
    }
    // A kind that does not fit its target is dropped at the sender.
    let out = send_kind(
        &mut m.nodes[0],
        3_300,
        MsgKind::Wallops,
        MsgTarget::Channel("#c".into()),
    );
    assert_eq!(out, vec![]);
    let out = send_kind(
        &mut m.nodes[0],
        3_300,
        MsgKind::Wallchops,
        MsgTarget::Broadcast,
    );
    assert_eq!(out, vec![]);
    assert_eq!(m.nodes[0].snapshot().counters.msg_local_dropped, 2);
}

fn msg(s: u32, kind: MsgKind, target: MsgTarget) -> crate::io::Message {
    crate::io::Message {
        origin: origin(s),
        msg_seq: 1,
        stamp: stamp_of(s, T0 + 5, 1),
        after_seq: 0,
        from: sid(s as u8),
        target,
        kind,
        text: "x".into(),
        tags: BTreeMap::new(),
    }
}

#[test]
fn received_wall_messages_are_checked_and_flooded() {
    let mut n = node(1, 4);
    establish_peer(&mut n, 1, 2);
    establish_peer(&mut n, 2, 3);
    establish_peer(&mut n, 3, 4);
    // hub3 heard and visible: a message is released only once its origin's server is.
    n.handle(
        t(2),
        bytes(2, &Frame::Digest(Digest::from(peer_beacon(3, 1, 0)))),
    );
    tick(&mut n, 3);
    // A kind unfit for its target closes the link.
    let bad = msg(2, MsgKind::Wallops, MsgTarget::Channel("#c".into()));
    let out = n.handle(t(5), bytes(1, &Frame::Message(bad)));
    assert_eq!(
        out,
        vec![Output::Close {
            link: LinkId(1),
            reason: "bad message target".into()
        }]
    );
    // A well-formed one is taken and flooded on.
    let good = msg(3, MsgKind::Wallusers, MsgTarget::Broadcast);
    let out = n.handle(t(6), bytes(2, &Frame::Message(good)));
    assert_eq!(delivered(&out), vec![(3, 1)]);
    assert_eq!(message_links(&out), vec![LinkId(3)]);
}

/// The directed target (`nick@server` towards a P10 service) is flooded like any message, and a received one with a
/// malformed name closes its link.
#[test]
fn directed_targets_are_flooded_and_checked() {
    let directed = |name: &str| MsgTarget::Directed {
        user: sid(9),
        name: name.into(),
    };
    let mut n = node(1, 4);
    establish_peer(&mut n, 1, 2);
    establish_peer(&mut n, 2, 3);
    establish_peer(&mut n, 3, 4);
    n.handle(
        t(2),
        bytes(2, &Frame::Digest(Digest::from(peer_beacon(3, 1, 0)))),
    );
    tick(&mut n, 3);
    // From hub3: delivered, flooded on.
    let good = msg(3, MsgKind::Privmsg, directed("X@services.testnet"));
    let out = n.handle(t(6), bytes(2, &Frame::Message(good)));
    assert_eq!(delivered(&out), vec![(3, 1)]);
    assert_eq!(message_links(&out), vec![LinkId(1), LinkId(3)]);
    // A name without `@` is no directed target.
    let bad = msg(2, MsgKind::Privmsg, directed("X"));
    let out = n.handle(t(7), bytes(1, &Frame::Message(bad)));
    assert_eq!(
        out,
        vec![Output::Close {
            link: LinkId(1),
            reason: "bad message target".into()
        }]
    );
}
