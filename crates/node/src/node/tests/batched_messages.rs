//! A message and a later event in one received batch (`node/messages.rs`, `release_before_insert`): the message is
//! released at its place in the order, before the event that removes or renames its sender or removes a recipient,
//! and what that event changed is kept for the call (`Node::at_release`), so the client layer can still render the
//! message as of its place, as IRCu delivers a `PRIVMSG` sent before the sender's `QUIT` or a recipient's `KICK`.

use ircu3_core::state::{Membership, User};

use crate::io::{AtRelease, MsgKind, MsgTarget};

use super::*;

/// hub1 and hub2 linked, each visible to the other, hub2's link to hub1 lagging: what hub2 sends waits in `parked`.
fn lagging_pair() -> Mesh {
    let mut m = Mesh::new(2, &[(0, 1)]);
    m.run();
    for ms in [500, 1_000, 1_500, 2_000] {
        m.tick_all(ms);
    }
    m.pause(0, 1);
    m
}

/// Everything parked for hub1, in order, handed to it as one `Bytes` input: one batch.
fn deliver_as_one_batch(m: &mut Mesh) -> Vec<Output> {
    let parked = std::mem::take(&mut m.parked);
    let mut data = Vec::new();
    let mut link = None;
    for (from, to, to_link, d) in parked {
        assert_eq!((from, to), (1, 0), "only hub2 -> hub1 is parked");
        link = Some(to_link);
        data.extend(d);
    }
    m.paused.clear();
    let link = link.expect("something parked");
    let out = m.nodes[0].handle(t(m.now_ms), Input::Bytes { link, data });
    m.absorb(0, out.clone());
    out
}

fn op(m: &mut Mesh, req: u64, op: InjectOp) {
    let at = m.now_ms;
    m.inject_op(1, req, op, at);
}

fn send(m: &mut Mesh, from: SessionId, target: MsgTarget, kind: MsgKind, text: &str) {
    let out = m.nodes[1].handle(
        t(m.now_ms),
        Input::SendMessage {
            from,
            target,
            kind,
            text: text.into(),
            tags: BTreeMap::new(),
        },
    );
    m.absorb(1, out);
}

fn to_c(m: &mut Mesh, from: SessionId, text: &str) {
    send(
        m,
        from,
        MsgTarget::Channel("#c".into()),
        MsgKind::Privmsg,
        text,
    );
}

fn quit(s: u8) -> InjectOp {
    InjectOp::Quit {
        session: sid(s),
        reason: "bye".into(),
    }
}

fn texts(out: &[Output]) -> Vec<String> {
    out.iter()
        .filter_map(|o| match o {
            Output::Deliver { message, .. } => Some(message.text.clone()),
            _ => None,
        })
        .collect()
}

/// What hub1 kept for the message it delivered with `text` in `out`.
fn at_release<'a>(m: &'a Mesh, out: &[Output], text: &str) -> Option<&'a AtRelease> {
    let message = out
        .iter()
        .find_map(|o| match o {
            Output::Deliver { message, .. } if message.text == text => Some(message),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{text} delivered"));
    m.nodes[0].at_release(message)
}

fn departed<'a>(m: &'a Mesh, out: &[Output], text: &str) -> Option<&'a User> {
    at_release(m, out, text).and_then(|a| a.sender.as_ref())
}

/// u2 on hub2 is known on hub1, in `#c` (its operator) with u1 of hub1.
fn with_users(m: &mut Mesh) {
    m.paused.clear();
    m.inject_op(1, 1, connect(2, "u2"), 2_000);
    m.inject_op(
        1,
        2,
        InjectOp::Join {
            session: sid(2),
            channel: "#c".into(),
            key: None,
        },
        2_000,
    );
    m.run();
    m.inject_op(0, 1, connect(1, "u1"), 2_000);
    m.inject_op(
        0,
        2,
        InjectOp::Join {
            session: sid(1),
            channel: "#c".into(),
            key: None,
        },
        2_000,
    );
    m.run();
    assert!(m.nodes[0].state().users.contains_key(&sid(2)));
    m.pause(0, 1);
}

#[test]
fn a_privmsg_then_quit_in_one_batch_keeps_the_departed_sender() {
    let mut m = lagging_pair();
    with_users(&mut m);
    send(
        &mut m,
        sid(2),
        MsgTarget::User(sid(1)),
        MsgKind::Privmsg,
        "hi",
    );
    op(&mut m, 3, quit(2));
    let out = deliver_as_one_batch(&mut m);
    assert_eq!(texts(&out), ["hi"]);
    assert!(!m.nodes[0].state().users.contains_key(&sid(2)), "u2 quit");
    let sender = departed(&m, &out, "hi").expect("u2 kept");
    assert_eq!(sender.nick, "u2");
    assert!(sender.channels.contains("#c"), "as it was before its QUIT");
}

#[test]
fn a_notice_then_quit_in_one_batch_keeps_the_departed_sender() {
    let mut m = lagging_pair();
    with_users(&mut m);
    send(
        &mut m,
        sid(2),
        MsgTarget::Channel("#c".into()),
        MsgKind::Notice,
        "note",
    );
    op(&mut m, 3, quit(2));
    let out = deliver_as_one_batch(&mut m);
    assert_eq!(texts(&out), ["note"]);
    assert_eq!(
        departed(&m, &out, "note").map(|u| u.nick.as_str()),
        Some("u2")
    );
}

#[test]
fn an_introduction_notice_and_quit_in_one_batch_keep_the_sender() {
    let mut m = lagging_pair();
    with_users(&mut m);
    op(&mut m, 3, connect(3, "Pseudo"));
    send(
        &mut m,
        sid(3),
        MsgTarget::User(sid(1)),
        MsgKind::Notice,
        "welcome",
    );
    op(&mut m, 4, quit(3));
    let out = deliver_as_one_batch(&mut m);
    assert_eq!(texts(&out), ["welcome"]);
    assert!(!m.nodes[0].state().users.contains_key(&sid(3)));
    assert_eq!(
        departed(&m, &out, "welcome").map(|u| u.nick.as_str()),
        Some("Pseudo")
    );
}

#[test]
fn a_nick_change_or_part_of_the_sender_after_the_message_keeps_nothing() {
    let mut m = lagging_pair();
    with_users(&mut m);
    to_c(&mut m, sid(2), "one");
    op(
        &mut m,
        3,
        InjectOp::NickChange {
            session: sid(2),
            nick: "u2b".into(),
        },
    );
    to_c(&mut m, sid(2), "two");
    op(
        &mut m,
        4,
        InjectOp::Part {
            session: sid(2),
            channel: "#c".into(),
            reason: "bye".into(),
        },
    );
    let out = deliver_as_one_batch(&mut m);
    assert_eq!(texts(&out), ["one", "two"]);
    // Still in the state: the client layer renders it from there. Nor did a member of hub1 leave `#c`.
    assert_eq!(m.nodes[0].state().users[&sid(2)].nick, "u2b");
    assert_eq!(at_release(&m, &out, "one"), None);
    assert_eq!(at_release(&m, &out, "two"), None);
}

#[test]
fn deliveries_come_after_the_state_change_and_in_order() {
    let mut m = lagging_pair();
    with_users(&mut m);
    for (i, text) in ["a", "b", "c"].into_iter().enumerate() {
        send(
            &mut m,
            sid(2),
            MsgTarget::User(sid(1)),
            MsgKind::Privmsg,
            text,
        );
        if i == 1 {
            op(&mut m, 3, quit(2));
        }
    }
    let out = deliver_as_one_batch(&mut m);
    // "c" was sent after the QUIT by a session that no longer exists: delivered by the node with nothing kept, so
    // the client layer drops it (no sender), as before.
    assert_eq!(texts(&out), ["a", "b", "c"]);
    assert!(departed(&m, &out, "b").is_some());
    assert_eq!(at_release(&m, &out, "c"), None);
    let kinds: Vec<&str> = out
        .iter()
        .filter_map(|o| match o {
            Output::StateChanged { .. } => Some("state"),
            Output::Deliver { .. } => Some("deliver"),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, ["state", "deliver", "deliver", "deliver"]);
}

/// Each `Deliver` names the first event of the call it came before (`before`), so a layer that relays the events one
/// by one can put the message in its place: "a" and "b" before the `QUIT` (the call's only event), "c" after it.
#[test]
fn deliveries_name_the_event_they_came_before() {
    let mut m = lagging_pair();
    with_users(&mut m);
    for (i, text) in ["a", "b", "c"].into_iter().enumerate() {
        send(
            &mut m,
            sid(2),
            MsgTarget::User(sid(1)),
            MsgKind::Privmsg,
            text,
        );
        if i == 1 {
            op(&mut m, 3, quit(2));
        }
    }
    let out = deliver_as_one_batch(&mut m);
    let before: Vec<(String, Option<u32>)> = out
        .iter()
        .filter_map(|o| match o {
            Output::Deliver { message, before } => Some((message.text.clone(), *before)),
            _ => None,
        })
        .collect();
    assert_eq!(
        before,
        [
            ("a".to_string(), Some(0)),
            ("b".to_string(), Some(0)),
            ("c".to_string(), None)
        ]
    );
}

#[test]
fn what_was_kept_lasts_one_call() {
    let mut m = lagging_pair();
    with_users(&mut m);
    send(
        &mut m,
        sid(2),
        MsgTarget::User(sid(1)),
        MsgKind::Privmsg,
        "hi",
    );
    op(&mut m, 3, quit(2));
    let out = deliver_as_one_batch(&mut m);
    assert!(departed(&m, &out, "hi").is_some());
    tick(&mut m.nodes[0], m.now_ms + 100);
    assert!(departed(&m, &out, "hi").is_none());
}

/// u2 sends `#c` a message and kicks u1, a member hub1 owns: hub1 keeps `#c`'s own members as they were when the
/// message was released, so u1 can still get it; a message sent after the `KICK` keeps nothing.
#[test]
fn a_kick_of_a_local_member_after_the_message_keeps_the_members() {
    let mut m = lagging_pair();
    with_users(&mut m);
    to_c(&mut m, sid(2), "before");
    op(
        &mut m,
        3,
        InjectOp::Kick {
            session: sid(2),
            channel: "#c".into(),
            target: sid(1),
            reason: "out".into(),
        },
    );
    to_c(&mut m, sid(2), "after");
    let out = deliver_as_one_batch(&mut m);
    assert_eq!(texts(&out), ["before", "after"]);
    assert!(
        !m.nodes[0].state().channels["#c"]
            .members
            .contains_key(&sid(1))
    );
    let kept = at_release(&m, &out, "before").expect("kept");
    assert_eq!(kept.sender, None, "u2 is still there");
    assert_eq!(
        kept.members,
        Some(BTreeMap::from([(sid(1), Membership::default())]))
    );
    assert_eq!(at_release(&m, &out, "after"), None);
}
