//! `INVITE` tests on the `query` harness.

use crate::commands::tests::query::*;
use ircu3_core::event::Payload;
use ircu3_core::ids::SessionId;

/// `far` creates `#far` (op) and invites `sa` to it.
fn far_invites(h: &mut H, p: &mut Peer, sa: SessionId) {
    p.event(
        h,
        Payload::ChannelJoin {
            session: FAR,
            channel: "#far".into(),
            key: None,
        },
    );
    p.event(
        h,
        Payload::ChannelInvite {
            session: FAR,
            channel: "#far".into(),
            target: sa,
        },
    );
}

#[test]
fn invite_from_a_peer_user_reaches_the_local_target() {
    let (mut h, mut p, a, sa) = with_peer();
    far_invites(&mut h, &mut p, sa);
    let until = h.now_ms + 100;
    p.live_until(&mut h, until);
    assert!(h.server.state().channels["#far"].invites.contains(&sa));
    assert_eq!(
        h.take(a),
        vec![":far!~far@far.example INVITE alice :#far".to_string()]
    );
}

#[test]
fn invite_from_a_split_hidden_user_is_not_sent() {
    let (mut h, mut p, a, sa) = with_peer();
    // The invite is applied while hub2 is visible, but the flush waits (not Ready) until hub2 is split away.
    h.server.ready_override = Some(false);
    far_invites(&mut h, &mut p, sa);
    let until = h.now_ms + 100;
    p.live_until(&mut h, until);
    assert!(h.server.state().channels["#far"].invites.contains(&sa));
    split(&mut h);
    h.server.ready_override = None;
    let until = h.now_ms + 100;
    h.advance(until);
    assert!(
        !h.take(a).iter().any(|l| l.contains("INVITE")),
        "no INVITE from a hidden server"
    );
    assert!(h.server.counters().dropped_hidden > 0);
}
