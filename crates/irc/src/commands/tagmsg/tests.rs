//! `TAGMSG` tests, on the `user` harness ([`crate::commands::tests::user`]).

use crate::commands::tests::user::*;

#[test]
fn tagmsg_needs_message_tags() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client_caps(2, "bob", "message-tags");
    h.send(a, "@+typing=active TAGMSG bob");
    assert_eq!(
        h.take(a),
        vec![format!(":{S} 421 alice TAGMSG :Unknown command")]
    );
    assert_eq!(h.take(b), Vec::<String>::new());
}

#[test]
fn tagmsg_reaches_message_tags_members_only() {
    let mut h = H::ready();
    let (a, sa) = h.client_caps(1, "alice", "message-tags");
    let (b, sb) = h.client_caps(2, "bob", "message-tags");
    let (c, sc) = h.client(3, "carol");
    for s in [sa, sb, sc] {
        h.join(s, "#c");
    }
    h.take(a);
    h.take(b);
    h.take(c);
    h.send(a, "@+typing=active TAGMSG #c");
    let lb = h.take(b);
    assert_eq!(lb.len(), 1, "{lb:?}");
    // IRCu's `CLIENTTAGDENY=*`: the TAGMSG goes, its client-only tags do not.
    assert!(lb[0].starts_with("@msgid="), "{lb:?}");
    assert!(
        lb[0].ends_with(" :alice!alice@192.0.2.1 TAGMSG #c"),
        "{lb:?}"
    );
    assert_eq!(h.take(c), Vec::<String>::new());
    assert_eq!(h.take(a), Vec::<String>::new());
}

#[test]
fn tagmsg_errors() {
    let mut h = H::ready();
    let (a, _) = h.client_caps(1, "alice", "message-tags");
    h.send(a, "TAGMSG");
    assert_eq!(
        h.take(a),
        vec![format!(":{S} 411 alice :No recipient given (TAGMSG)")]
    );
    h.send(a, "TAGMSG nobody,#none");
    assert_eq!(
        h.take(a),
        vec![
            format!(":{S} 401 alice nobody :No such nick"),
            format!(":{S} 403 alice #none :No such channel"),
        ]
    );
}
