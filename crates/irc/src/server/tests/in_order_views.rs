//! Live events reaching a server in one read (one node call, one view flush) are shown one by one, in log order, as
//! ircu2 relays each line it processes: a change and the change that undoes it are both shown, and the lines keep the
//! order of their events. Over a mesh of real servers (`server::test_mesh`) whose link lags, so what hub1's clients
//! do meanwhile reaches hub2 as one `Bytes` input.

use crate::server::ConnId;
use crate::server::test_mesh::Mesh;

const ALICE: &str = ":alice!alice@198.51.100.1";
const CAROL: &str = ":carol!carol@198.51.100.3";

/// alice (channel operator, she created it) and carol on hub1, bob on hub2, all in `#c`; their lines taken.
fn channel(m: &mut Mesh) -> (ConnId, ConnId, ConnId) {
    let alice = m.plain(0, "198.51.100.1", "alice");
    m.send(alice, "JOIN #c\r\n");
    m.run(100);
    let carol = m.plain(0, "198.51.100.3", "carol");
    let bob = m.plain(1, "198.51.100.2", "bob");
    m.send(carol, "JOIN #c\r\n");
    m.send(bob, "JOIN #c\r\n");
    m.run(300);
    for c in [alice, carol, bob] {
        m.take(c);
    }
    (alice, carol, bob)
}

/// What `bob` (hub2) is shown of `text`, sent by `conn` (hub1) while the link lags and handed to hub2 in one read.
fn in_one_read(m: &mut Mesh, conn: ConnId, text: &str, bob: ConnId) -> Vec<String> {
    m.pause(0, 1);
    m.send(conn, text);
    m.run(5);
    m.resume_in_one_read(0, 1);
    m.take(bob)
}

#[test]
fn a_mode_unset_and_set_again_in_one_read_shows_both() {
    let mut m = Mesh::new(2);
    let (alice, _carol, bob) = channel(&mut m);
    m.send(alice, "MODE #c +m\r\n");
    m.run(100);
    m.take(bob);
    let lines = in_one_read(&mut m, alice, "MODE #c -m\r\nMODE #c +m\r\n", bob);
    assert_eq!(
        lines,
        [format!("{ALICE} MODE #c -m"), format!("{ALICE} MODE #c +m")]
    );
}

#[test]
fn an_op_then_a_deop_in_one_read_shows_both() {
    let mut m = Mesh::new(2);
    let (alice, _carol, bob) = channel(&mut m);
    let lines = in_one_read(&mut m, alice, "MODE #c +o bob\r\nMODE #c -o bob\r\n", bob);
    assert_eq!(
        lines,
        [
            format!("{ALICE} MODE #c +o bob"),
            format!("{ALICE} MODE #c -o bob")
        ]
    );
}

#[test]
fn a_join_then_a_part_in_one_read_shows_both() {
    let mut m = Mesh::new(2);
    let (_alice, carol, bob) = channel(&mut m);
    m.send(carol, "PART #c\r\n");
    m.run(100);
    m.take(bob);
    let lines = in_one_read(&mut m, carol, "JOIN #c\r\nPART #c :later\r\n", bob);
    assert_eq!(
        lines,
        [
            format!("{CAROL} JOIN #c"),
            format!("{CAROL} PART #c :later")
        ]
    );
}

#[test]
fn a_kick_after_a_mode_in_one_read_comes_after_it() {
    let mut m = Mesh::new(2);
    let (alice, _carol, bob) = channel(&mut m);
    let lines = in_one_read(&mut m, alice, "MODE #c +m\r\nKICK #c carol :out\r\n", bob);
    assert_eq!(
        lines,
        [
            format!("{ALICE} MODE #c +m"),
            format!("{ALICE} KICK #c carol :out")
        ]
    );
}

#[test]
fn a_nick_change_then_a_quit_in_one_read_shows_both() {
    let mut m = Mesh::new(2);
    let (_alice, carol, bob) = channel(&mut m);
    let lines = in_one_read(&mut m, carol, "NICK carol2\r\nQUIT :bye\r\n", bob);
    assert_eq!(
        lines,
        [
            format!("{CAROL} NICK carol2"),
            ":carol2!carol@198.51.100.3 QUIT :Quit: bye".to_string()
        ]
    );
}

#[test]
fn a_topic_set_twice_in_one_read_shows_both() {
    let mut m = Mesh::new(2);
    let (alice, _carol, bob) = channel(&mut m);
    let lines = in_one_read(&mut m, alice, "TOPIC #c :one\r\nTOPIC #c :two\r\n", bob);
    assert_eq!(
        lines,
        [
            format!("{ALICE} TOPIC #c :one"),
            format!("{ALICE} TOPIC #c :two")
        ]
    );
}
