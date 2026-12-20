//! Live changes reach the peer one by one, in log order, also when several reach the gateway in one read (one node
//! input, one outbound pass): a change and the change that undoes it both go out, a `KICK` after a `MODE -o` comes
//! after it, and a message sent before a `QUIT` is relayed before it (border.rs, "Outbound"). The step check is on
//! (`B::build`): every step is compared with a whole diff, and every pass must leave nothing to send.

use super::*;

/// alice (op) and bob in `#c` on hub2, the peer linked and past its burst; the link's lines so far taken.
fn linked() -> (B, ConnId, SessionId, ConnId, SessionId) {
    let mut b = B::new();
    let (alice, alice_sid) = b.client(1, "alice");
    let (bob, bob_sid) = b.client(2, "bob");
    b.cmd(alice, "JOIN #c");
    b.cmd(bob, "JOIN #c");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.settle();
    b.take_link();
    (b, alice, alice_sid, bob, bob_sid)
}

/// `#c`'s timestamp, as the lines carry it.
fn ts(b: &B, chan: &str) -> u64 {
    b.server.state().channels[chan].created.wall_ms / 1000
}

/// The lines one hub2 read of `commands` from `conn` (one client write) makes the gateway send.
fn one_read(b: &mut B, conn: ConnId, commands: &[&str]) -> Vec<String> {
    let stepped = b.server.border.stepped;
    let text = commands.join("\r\n");
    b.hub_read(|b| b.send(conn, &text));
    assert_eq!(b.server.border.stepped - stepped, 1, "one stepping pass");
    b.take_link()
}

#[test]
fn a_mode_and_its_undoing_both_go_out() {
    let (mut b, alice, ..) = linked();
    b.cmd(alice, "MODE #c +m");
    b.take_link();
    let t = ts(&b, "#c");
    let lines = one_read(&mut b, alice, &["MODE #c -m", "MODE #c +m"]);
    assert_eq!(
        lines,
        [
            format!("{ALICE_NN} M #c -m {t}"),
            format!("{ALICE_NN} M #c +m {t}")
        ]
    );
}

#[test]
fn an_op_and_a_deop_both_go_out() {
    let (mut b, alice, _, _, bob_sid) = linked();
    let bob = b.numeric(bob_sid);
    let t = ts(&b, "#c");
    let lines = one_read(&mut b, alice, &["MODE #c +o bob", "MODE #c -o bob"]);
    assert_eq!(
        lines,
        [
            format!("{ALICE_NN} M #c +o {bob} {t}"),
            format!("{ALICE_NN} M #c -o {bob} {t}")
        ]
    );
}

#[test]
fn a_join_and_a_part_both_go_out() {
    let (mut b, _, _, bob, bob_sid) = linked();
    let bob_nn = b.numeric(bob_sid);
    let lines = one_read(&mut b, bob, &["JOIN #d", "PART #d :later"]);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].starts_with(&format!("{bob_nn} C #d ")),
        "{lines:?}"
    );
    assert_eq!(lines[1], format!("{bob_nn} L #d :later"));
}

#[test]
fn a_kick_after_a_deop_comes_after_it() {
    let (mut b, alice, _, _, bob_sid) = linked();
    b.cmd(alice, "MODE #c +o bob");
    b.take_link();
    let bob = b.numeric(bob_sid);
    let t = ts(&b, "#c");
    let lines = one_read(&mut b, alice, &["MODE #c -o bob", "KICK #c bob :out"]);
    assert_eq!(
        lines,
        [
            format!("{ALICE_NN} M #c -o {bob} {t}"),
            format!("{ALICE_NN} K #c {bob} :out")
        ]
    );
}

#[test]
fn a_nick_change_before_a_quit_goes_out() {
    let (mut b, _, _, bob, bob_sid) = linked();
    let bob_nn = b.numeric(bob_sid);
    let lines = one_read(&mut b, bob, &["NICK bobby", "QUIT :bye"]);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].starts_with(&format!("{bob_nn} N bobby ")),
        "{lines:?}"
    );
    assert!(lines[1].starts_with(&format!("{bob_nn} Q :")), "{lines:?}");
}

#[test]
fn two_topics_both_go_out_from_their_setters() {
    let (mut b, alice, _, bob, bob_sid) = linked();
    b.cmd(alice, "MODE #c +o bob");
    b.take_link();
    let bob_nn = b.numeric(bob_sid);
    let stepped = b.server.border.stepped;
    b.hub_read(|b| {
        b.send(alice, "TOPIC #c :one");
        b.send(bob, "TOPIC #c :two");
    });
    assert_eq!(b.server.border.stepped - stepped, 1);
    let lines = b.take_link();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].starts_with(&format!("{ALICE_NN} T #c ")) && lines[0].ends_with(" :one"),
        "{lines:?}"
    );
    assert!(
        lines[1].starts_with(&format!("{bob_nn} T #c ")) && lines[1].ends_with(" :two"),
        "{lines:?}"
    );
}

/// A message to a P10 user and the sender's `QUIT` in one read: the message goes first, from the sender, as ircu2
/// relays it (before, the sender was gone from the peer's view when the messages went, and it was dropped).
#[test]
fn a_message_before_a_quit_is_relayed_before_it() {
    let (mut b, _, _, bob, bob_sid) = linked();
    let bob_nn = b.numeric(bob_sid);
    let lines = one_read(&mut b, bob, &["PRIVMSG X :hello", "QUIT :bye"]);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0], format!("{bob_nn} P AzAAA :hello"));
    assert!(lines[1].starts_with(&format!("{bob_nn} Q :")), "{lines:?}");
}

/// An invite of a P10 user and the inviter's `PART` that destroys the channel, in one read: the invite goes at its
/// place, while the channel still exists (before, it was checked against the state after the read and dropped).
#[test]
fn an_invite_goes_at_its_place() {
    let (mut b, alice, ..) = linked();
    b.cmd(alice, "JOIN #inv");
    b.take_link();
    let t = ts(&b, "#inv");
    let lines = one_read(&mut b, alice, &["INVITE X #inv", "PART #inv"]);
    assert_eq!(
        lines,
        [
            format!("{ALICE_NN} I X #inv {t}"),
            format!("{ALICE_NN} L #inv :")
        ]
    );
}

/// A mesh mode that apply ignores (its sender holds no op) changes nothing and sends nothing; the change after it in
/// the same read still goes out.
#[test]
fn a_mode_apply_ignores_sends_nothing() {
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    b.server.set_p10_step_check(true);
    let (alice, _) = b.client(1, "alice");
    b.cmd(alice, "JOIN #c");
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.settle();
    b.advance(b.now_ms + 10);
    let far = SessionId(9_001);
    leaf.user(&mut b, far, "far");
    leaf.event(
        &mut b,
        Payload::ChannelJoin {
            session: far,
            channel: "#c".into(),
            key: None,
        },
    );
    b.take_link();
    let stepped = b.server.border.stepped;
    leaf.event(
        &mut b,
        Payload::ChannelMode {
            session: far,
            channel: "#c".into(),
            changes: vec![ircu3_core::event::ModeChange::Flag {
                flag: ircu3_core::event::ChanFlag::Moderated,
                on: true,
            }],
        },
    );
    assert!(!b.server.state().channels["#c"].modes.moderated);
    assert_eq!(b.server.border.stepped - stepped, 1);
    assert_eq!(b.take_link(), Vec::<String>::new());
}

/// A peer user's `MODE` the mesh refuses (it holds no op there) is bounced right after it, from our server; two
/// refused in batches of one pass on different channels are bounced each after its own line, in that order.
#[test]
fn a_refused_peer_mode_is_bounced_right_after_it() {
    let (mut b, alice, ..) = linked();
    b.cmd(alice, "JOIN #zz");
    b.cmd(alice, "JOIN #aa");
    b.peer("BAAAA J #zz");
    b.peer("BAAAA J #aa");
    b.take_link();
    let (zz, aa) = (ts(&b, "#zz"), ts(&b, "#aa"));
    b.peer("BAAAA M #zz +m");
    assert!(!b.server.state().channels["#zz"].modes.moderated);
    assert_eq!(b.take_link(), [format!("AB M #zz -m {zz}")]);
    // A message between two lines splits them into two batches (the message follows the first), one pass.
    let stepped = b.server.border.stepped;
    b.peer_read(&["BAAAA M #zz +m", "BAAAA P #c :hi", "BAAAA M #aa +m"]);
    assert_eq!(b.server.border.stepped - stepped, 1);
    assert_eq!(
        b.take_link(),
        [format!("AB M #zz -m {zz}"), format!("AB M #aa -m {aa}")]
    );
}

/// A refused peer line whose channel a later batch of the same pass also changes is bounced once that batch is
/// reached: an earlier bounce would undo the later batch's lines, which the peer already holds.
#[test]
fn a_refused_peer_mode_touched_again_later_is_bounced_at_the_last_batch() {
    let (mut b, alice, ..) = linked();
    b.cmd(alice, "JOIN #zz");
    b.peer("BAAAA J #zz");
    b.take_link();
    let zz = ts(&b, "#zz");
    let stepped = b.server.border.stepped;
    b.peer_read(&["BAAAA M #zz +m", "BAAAA P #c :hi", "BAAAA M #zz +s"]);
    assert_eq!(b.server.border.stepped - stepped, 1);
    assert_eq!(b.take_link(), [format!("AB M #zz -sm {zz}")]);
}

/// A mesh change and then a peer batch in one pass (the peer's lines were waiting while the mesh input came): the
/// peer's view already holds the batch, so the pass sends the net change.
#[test]
fn a_mixed_pass_sends_the_net_change() {
    let (mut b, alice, ..) = linked();
    let (diffs, stepped) = (b.server.border.diffs, b.server.border.stepped);
    {
        let l = b.server.border.links.get_mut(&LINK).expect("link");
        let line = "BAAAA J #c".to_string();
        l.proto.queued += line.len();
        l.proto.queue.push_back(line);
    }
    b.hub_read(|b| b.send(alice, "MODE #c +m"));
    assert_eq!(b.server.border.diffs - diffs, 1, "one net pass");
    assert_eq!(b.server.border.stepped, stepped);
    let t = ts(&b, "#c");
    assert_eq!(b.take_link(), [format!("{ALICE_NN} M #c +m {t}")]);
}
