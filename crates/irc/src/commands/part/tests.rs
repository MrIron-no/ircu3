//! `PART` tests, on the `channel` harness ([`crate::commands::tests::channel`]).

use crate::commands::tests::channel::*;

#[test]
fn part_errors_and_lists() {
    let (mut h, a, sa, b, _) = H::pair();
    assert_eq!(codes(&h.cmd(a, "PART")), vec!["461"]);
    assert_eq!(
        h.cmd(a, "PART #nope"),
        vec![format!(":{S} 403 alice #nope :No such channel")]
    );
    h.cmd(b, "JOIN #b");
    assert_eq!(
        h.cmd(a, "PART #b"),
        vec![format!(":{S} 442 alice #b :You're not on that channel")]
    );
    h.cmd(a, "JOIN #d");
    let l = h.cmd(a, "PART #c,#nope,#d");
    assert!(has(&l, " 403 alice #nope"), "{l:?}");
    assert!(l.contains(&format!("{A} PART #c")), "{l:?}");
    assert!(l.contains(&format!("{A} PART #d")), "{l:?}");
    assert!(h.server.state().users[&sa].channels.is_empty());
    assert_eq!(h.take(b), vec![format!("{A} PART #c")]);
}

#[test]
fn part_reason_is_dropped_when_the_member_cannot_speak() {
    let (mut h, a, b) = muted_bob();
    let bob = ":bob!bob@192.0.2.2";
    h.send(b, "PART #c :moderated");
    assert_eq!(h.take(a), vec![format!("{bob} PART #c")]);
    assert_eq!(h.take(b), vec![format!("{bob} PART #c")]);
    h.send(b, "PART #d :banned");
    assert_eq!(h.take(a), vec![format!("{bob} PART #d")]);
    h.send(b, "PART #e :voiced");
    assert_eq!(h.take(a), vec![format!("{bob} PART #e :voiced")]);
    // An op always keeps the reason.
    h.send(a, "PART #c :op");
    assert_eq!(
        h.take(a),
        vec![":alice!alice@192.0.2.1 PART #c :op".to_string()]
    );
}
