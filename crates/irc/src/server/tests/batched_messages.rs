//! A message and a later event arriving in one batch: IRCu delivers a `PRIVMSG` sent before the sender's `QUIT` (or
//! `NICK`, `PART`) or a recipient's `KICK`, and so does the receiving server here, rendering the message as of its
//! place in the order (`Node::at_release`; docs/design/split-semantics.md "A message and a later event in one batch"). Over a
//! mesh of real servers (`server::test_mesh`) whose link lags, so what hub1 sends meanwhile reaches hub2 as one
//! `Bytes` input.

use ircu3_node::io::{Input, LinkId};

use crate::server::ServerInput;
use crate::server::test_mesh::{Item, Mesh, has};

/// Everything parked on the lagging link for `to`, handed to it in one `Bytes` input, then the mesh runs on.
fn resume_as_one_batch(m: &mut Mesh, from: usize, to: usize) {
    m.run(5);
    let parked = std::mem::take(&mut m.parked);
    let mut data = Vec::new();
    m.paused.clear();
    for (t, f, d) in parked {
        if (t, f) == (to, from) {
            data.extend(d);
        } else {
            let at = m.now_ms;
            m.schedule(
                at,
                Item::Bytes {
                    to: t,
                    from: f,
                    data: d,
                },
            );
        }
    }
    assert!(!data.is_empty(), "something was parked");
    m.input(
        to,
        ServerInput::Node(Input::Bytes {
            link: LinkId(from as u64 + 1),
            data,
        }),
    );
    m.run(100);
}

/// alice on hub1 and bob on hub2, both in `#c`, their lines taken; the link from hub1 to hub2 lags.
fn alice_and_bob(m: &mut Mesh) -> (crate::server::ConnId, crate::server::ConnId) {
    let alice = m.plain(0, "198.51.100.1", "alice");
    let bob = m.plain(1, "198.51.100.2", "bob");
    m.send(alice, "JOIN #c\r\n");
    m.send(bob, "JOIN #c\r\n");
    m.run(300);
    m.take(alice);
    m.take(bob);
    m.pause(0, 1);
    (alice, bob)
}

fn dropped(m: &Mesh, hub: usize) -> u64 {
    m.server(hub).counters().dropped_deliveries
}

#[test]
fn a_privmsg_then_quit_in_one_batch_is_delivered() {
    let mut m = Mesh::new(2);
    let (alice, bob) = alice_and_bob(&mut m);
    m.send(alice, "PRIVMSG bob :hi\r\nQUIT :bye\r\n");
    let before = dropped(&m, 1);
    resume_as_one_batch(&mut m, 0, 1);
    let lines = m.take(bob);
    assert!(
        has(&lines, ":alice!alice@198.51.100.1 PRIVMSG bob :hi"),
        "{lines:?}"
    );
    assert!(
        has(&lines, ":alice!alice@198.51.100.1 QUIT :Quit: bye"),
        "{lines:?}"
    );
    assert_eq!(dropped(&m, 1), before);
}

#[test]
fn a_notice_then_quit_in_one_batch_is_delivered() {
    let mut m = Mesh::new(2);
    let (alice, bob) = alice_and_bob(&mut m);
    m.send(alice, "NOTICE #c :note\r\nQUIT :bye\r\n");
    resume_as_one_batch(&mut m, 0, 1);
    let lines = m.take(bob);
    assert!(
        has(&lines, ":alice!alice@198.51.100.1 NOTICE #c :note"),
        "{lines:?}"
    );
}

#[test]
fn a_user_introduced_noticing_and_quitting_in_one_batch_is_delivered() {
    let mut m = Mesh::new(2);
    let bob = m.plain(1, "198.51.100.2", "bob");
    m.run(300);
    m.take(bob);
    m.pause(0, 1);
    let carol = m.open(0, "198.51.100.3");
    m.send(
        carol,
        "NICK carol\r\nUSER carol 0 * :carol\r\nNOTICE bob :welcome\r\nQUIT :done\r\n",
    );
    resume_as_one_batch(&mut m, 0, 1);
    let lines = m.take(bob);
    assert!(
        has(&lines, ":carol!carol@198.51.100.3 NOTICE bob :welcome"),
        "{lines:?}"
    );
}

#[test]
fn a_nick_change_between_messages_keeps_their_place() {
    let mut m = Mesh::new(2);
    let (alice, bob) = alice_and_bob(&mut m);
    m.send(
        alice,
        "PRIVMSG #c :one\r\nNICK alice2\r\nPRIVMSG #c :two\r\n",
    );
    resume_as_one_batch(&mut m, 0, 1);
    let lines = m.take(bob);
    // Each message in its place around the `NICK` (in-order views), with the nick the sender had there.
    let at = |needle: &str| {
        lines
            .iter()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("{needle}: {lines:?}"))
    };
    let one = at(":alice!alice@198.51.100.1 PRIVMSG #c :one");
    let nick = at(":alice!alice@198.51.100.1 NICK alice2");
    let two = at(":alice2!alice@198.51.100.1 PRIVMSG #c :two");
    assert!(one < nick && nick < two, "{lines:?}");
}

#[test]
fn a_part_after_the_message_still_delivers_it() {
    let mut m = Mesh::new(2);
    let (alice, bob) = alice_and_bob(&mut m);
    m.send(alice, "PRIVMSG #c :before\r\nPART #c\r\n");
    resume_as_one_batch(&mut m, 0, 1);
    let lines = m.take(bob);
    assert!(
        has(&lines, ":alice!alice@198.51.100.1 PRIVMSG #c :before"),
        "{lines:?}"
    );
}

#[test]
fn a_departed_sender_keeps_its_account_and_is_still_silenced() {
    let mut m = Mesh::new(2);
    let alice = m.login(0, "198.51.100.1", "message-tags", "acct");
    m.send(alice, "NICK alice\r\nUSER alice 0 * :alice\r\nCAP END\r\n");
    let bob = m.login(1, "198.51.100.2", "account-tag", "bobacct");
    m.send(bob, "NICK bob\r\nUSER bob 0 * :bob\r\nCAP END\r\n");
    let dave = m.plain(1, "198.51.100.4", "dave");
    m.send(dave, "SILENCE +alice!*@*\r\n");
    m.run(300);
    m.take(alice);
    m.take(bob);
    m.take(dave);
    m.pause(0, 1);
    m.send(alice, "PRIVMSG bob :hi\r\nPRIVMSG dave :hi\r\nQUIT\r\n");
    resume_as_one_batch(&mut m, 0, 1);
    let lines = m.take(bob);
    assert!(
        has(
            &lines,
            "@account=acct :alice!alice@198.51.100.1 PRIVMSG bob :hi"
        ),
        "{lines:?}"
    );
    let lines = m.take(dave);
    assert!(!has(&lines, "PRIVMSG"), "silenced: {lines:?}");
}

#[test]
fn the_senders_own_server_delivers_before_the_quit() {
    let mut m = Mesh::new(2);
    let alice = m.plain(0, "198.51.100.1", "alice");
    let carol = m.plain(0, "198.51.100.3", "carol");
    m.run(300);
    m.take(carol);
    m.send(alice, "PRIVMSG carol :local\r\nQUIT\r\n");
    let lines = m.take(carol);
    assert!(
        has(&lines, ":alice!alice@198.51.100.1 PRIVMSG carol :local"),
        "{lines:?}"
    );
}

/// `+c` on the target counts the channels a departed sender was on when its message was released: alice left `#c`
/// and quit right behind her message to bob, and it still reaches him; carol never shared a channel with him.
#[test]
fn common_channels_of_a_departed_sender_are_those_it_had() {
    let mut m = Mesh::new(2);
    let (alice, bob) = alice_and_bob(&mut m);
    m.paused.clear();
    let carol = m.plain(0, "198.51.100.3", "carol");
    m.send(bob, "MODE bob +c\r\n");
    m.run(300);
    m.take(bob);
    m.pause(0, 1);
    m.send(alice, "PRIVMSG bob :shared\r\nPART #c\r\nQUIT\r\n");
    m.send(carol, "PRIVMSG bob :stranger\r\nQUIT\r\n");
    resume_as_one_batch(&mut m, 0, 1);
    let lines = m.take(bob);
    assert!(has(&lines, "PRIVMSG bob :shared"), "{lines:?}");
    assert!(!has(&lines, "PRIVMSG bob :stranger"), "{lines:?}");
}

/// A recipient a later event of the batch removed from the channel (alice kicks bob right behind her message) was a
/// member at the message's place, as in IRCu, where bob reads the message and then the `KICK`; a message sent after
/// the `KICK` does not reach him.
#[test]
fn a_kick_of_the_recipient_after_the_message_still_delivers_it() {
    let mut m = Mesh::new(2);
    let (alice, bob) = alice_and_bob(&mut m);
    m.send(
        alice,
        "PRIVMSG #c :before\r\nKICK #c bob :out\r\nPRIVMSG #c :after\r\n",
    );
    resume_as_one_batch(&mut m, 0, 1);
    let lines = m.take(bob);
    assert!(
        has(&lines, ":alice!alice@198.51.100.1 PRIVMSG #c :before"),
        "{lines:?}"
    );
    assert!(has(&lines, " KICK #c bob :out"), "{lines:?}");
    assert!(!has(&lines, "PRIVMSG #c :after"), "{lines:?}");
    let message = lines.iter().position(|l| l.contains("PRIVMSG #c :before"));
    let kick = lines.iter().position(|l| l.contains(" KICK #c bob :out"));
    assert!(message < kick, "the message before the KICK: {lines:?}");
}

/// WALLCHOPS to an operator deopped right behind it: it was an operator at the message's place.
#[test]
fn a_wallchops_before_a_deop_reaches_the_operator() {
    let mut m = Mesh::new(2);
    let (alice, bob) = alice_and_bob(&mut m);
    m.paused.clear();
    m.send(alice, "MODE #c +o bob\r\n");
    m.run(300);
    m.take(bob);
    m.pause(0, 1);
    m.send(alice, "WALLCHOPS #c :ops\r\nMODE #c -o bob\r\n");
    resume_as_one_batch(&mut m, 0, 1);
    let lines = m.take(bob);
    assert!(
        has(&lines, ":alice!alice@198.51.100.1 NOTICE @#c :@ ops"),
        "{lines:?}"
    );
}

/// `TOPIC` lines enough for a flush to show the net change of the batch they end (`MAX_VIEW_STEPS`), as a flush does
/// after a rewind, a heal or a burst.
fn past_the_view_steps() -> String {
    (0..=crate::server::MAX_VIEW_STEPS)
        .map(|i| format!("TOPIC #c :t{i}\r\n"))
        .collect()
}

/// The kick of a recipient right behind the message in a flush that shows the net change: the views come first, so
/// bob is shown the `KICK` before any delivery, and the message after it would be one IRCu never sends (a server
/// relays a channel line to the members it has when it reads it). He does not get it; a member still shown the channel
/// does.
#[test]
fn a_kick_of_the_recipient_in_a_net_change_flush_never_delivers_after_it() {
    let mut m = Mesh::new(2);
    let (alice, bob) = alice_and_bob(&mut m);
    let carol = m.plain(1, "198.51.100.3", "carol");
    m.paused.clear();
    m.send(carol, "JOIN #c\r\n");
    m.run(300);
    m.take(bob);
    m.take(carol);
    m.pause(0, 1);
    let batch = format!(
        "PRIVMSG #c :before\r\nKICK #c bob :out\r\n{}",
        past_the_view_steps()
    );
    m.send(alice, &batch);
    resume_as_one_batch(&mut m, 0, 1);
    let lines = m.take(bob);
    let kick = lines.iter().position(|l| l.contains(" KICK #c bob :out"));
    assert!(kick.is_some(), "{lines:?}");
    assert!(
        !has(&lines, "PRIVMSG #c :before"),
        "the message after the KICK that took bob out: {lines:?}"
    );
    let lines = m.take(carol);
    assert!(
        has(&lines, ":alice!alice@198.51.100.1 PRIVMSG #c :before"),
        "{lines:?}"
    );
    let last = crate::server::MAX_VIEW_STEPS;
    assert!(has(&lines, &format!("TOPIC #c :t{last}")), "{lines:?}");
}

/// A WALLCHOPS before a deop in a flush that shows the net change: the operator, still shown the channel, gets it with
/// its status at the message's place.
#[test]
fn a_wallchops_before_a_deop_in_a_net_change_flush_reaches_the_operator() {
    let mut m = Mesh::new(2);
    let (alice, bob) = alice_and_bob(&mut m);
    m.paused.clear();
    m.send(alice, "MODE #c +o bob\r\n");
    m.run(300);
    m.take(bob);
    m.pause(0, 1);
    let batch = format!(
        "WALLCHOPS #c :ops\r\nMODE #c -o bob\r\n{}",
        past_the_view_steps()
    );
    m.send(alice, &batch);
    resume_as_one_batch(&mut m, 0, 1);
    let lines = m.take(bob);
    assert!(
        has(&lines, ":alice!alice@198.51.100.1 NOTICE @#c :@ ops"),
        "{lines:?}"
    );
}
