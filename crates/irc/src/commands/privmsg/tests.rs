//! `PRIVMSG` tests, on the `user` harness ([`crate::commands::tests::user`]).

use crate::commands::tests::user::*;

#[test]
fn privmsg_to_a_channel_reaches_the_other_members() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    let (c, _) = h.client(3, "carol");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.take(b);
    h.send(a, "PRIVMSG #C :hello all");
    assert_eq!(h.take(a), Vec::<String>::new(), "no echo");
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 PRIVMSG #c :hello all".to_string()]
    );
    assert_eq!(h.take(c), Vec::<String>::new());
    h.send(a, "NOTICE #c :n");
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 NOTICE #c :n".to_string()]
    );
}

#[test]
fn privmsg_to_a_user_reaches_that_user() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    h.send(a, "PRIVMSG BOB :psst there");
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 PRIVMSG bob :psst there".to_string()]
    );
    assert_eq!(h.take(a), Vec::<String>::new());
    // The text is the last parameter.
    h.send(a, "PRIVMSG bob word");
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 PRIVMSG bob :word".to_string()]
    );
}
