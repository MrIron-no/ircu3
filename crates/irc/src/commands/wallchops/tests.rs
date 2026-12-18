//! WALLCHOPS, WALLVOICES and `NOTICE @#chan` on the `user` harness. Expected lines are IRCu's:
//! `m_wallchops.c` 103-139, `m_wallvoices.c` 102-138, `m_notice.c` 124-127, and the rendering of `send.c`
//! `sendcmdto_channel_butone` 985-986 (`NOTICE @<chan> :<@ or +> <text>`, members skipped per 999-1002).

use crate::commands::tests::user::*;
use crate::server::ConnId;

fn cmd(h: &mut H, conn: ConnId, text: &str) -> Vec<String> {
    h.send(conn, text);
    h.take(conn)
}

/// `#c`: alice (op, `echo-message`), bob (voiced), carol, dave (op, deaf `+d`); eve is not on it. Output consumed.
fn channel() -> (H, [ConnId; 5]) {
    let mut h = H::ready();
    let (a, _) = h.client_caps(1, "alice", "echo-message");
    let (b, _) = h.client(2, "bob");
    let (c, _) = h.client(3, "carol");
    let (d, _) = h.client(4, "dave");
    let (e, _) = h.client(5, "eve");
    cmd(&mut h, a, "JOIN #c");
    for x in [b, c, d] {
        cmd(&mut h, x, "JOIN #c");
    }
    cmd(&mut h, a, "MODE #c +vo bob dave");
    cmd(&mut h, d, "MODE dave +d");
    for x in [a, b, c, d, e] {
        h.take(x);
    }
    (h, [a, b, c, d, e])
}

const NONE: [&str; 0] = [];

#[test]
fn wallchops_reaches_channel_operators_that_are_not_deaf() {
    let (mut h, [a, b, c, d, _]) = channel();
    assert!(cmd(&mut h, b, "WALLCHOPS #c :ops, look").is_empty());
    assert_eq!(h.take(a), [":bob!bob@192.0.2.2 NOTICE @#c :@ ops, look"]);
    assert_eq!(h.take(c), NONE);
    assert_eq!(h.take(d), NONE, "deaf");
    // The sender's `echo-message` copy is the same NOTICE (`m_wallchops.c` 127-129).
    assert_eq!(
        cmd(&mut h, a, "WALLCHOPS #C :self"),
        [":alice!alice@192.0.2.1 NOTICE @#c :@ self"]
    );
    assert_eq!(h.take(b), NONE);
}

#[test]
fn wallvoices_reaches_voiced_members_and_operators() {
    let (mut h, [a, b, c, d, _]) = channel();
    assert!(cmd(&mut h, c, "WALLVOICES #c :voices").is_empty());
    assert_eq!(h.take(a), [":carol!carol@192.0.2.3 NOTICE @#c :+ voices"]);
    assert_eq!(h.take(b), [":carol!carol@192.0.2.3 NOTICE @#c :+ voices"]);
    assert_eq!(h.take(d), NONE, "deaf");
    // IRCu's echo names `@<chan>` for WALLVOICES too (`m_wallvoices.c` 127-129).
    assert_eq!(
        cmd(&mut h, a, "WALLVOICES #c :v"),
        [":alice!alice@192.0.2.1 NOTICE @#c :+ v"]
    );
    assert_eq!(h.take(b), [":alice!alice@192.0.2.1 NOTICE @#c :+ v"]);
    assert_eq!(h.take(c), NONE);
}

/// `m_notice.c` 124-127: `NOTICE @#chan` is a WALLCHOPS to the rest of the target.
#[test]
fn notice_to_at_channel_is_wallchops() {
    let (mut h, [a, b, c, _, _]) = channel();
    assert!(cmd(&mut h, c, "NOTICE @#c :psst").is_empty());
    assert_eq!(h.take(a), [":carol!carol@192.0.2.3 NOTICE @#c :@ psst"]);
    assert_eq!(h.take(b), NONE);
    // The whole rest is the channel name: `@#c,#d` names no channel (403, as WALLCHOPS).
    assert_eq!(
        cmd(&mut h, c, "NOTICE @#c,#d :x"),
        [format!(":{S} 403 carol #c,#d :No such channel")]
    );
    // NOTICE's own 412 comes first.
    assert_eq!(
        cmd(&mut h, c, "NOTICE @#c"),
        [format!(":{S} 412 carol :No text to send")]
    );
}

/// `m_privmsg.c` 133-140: `@#chan` is no channel for PRIVMSG; it goes to `relay_directed_message`, which finds no
/// server `#chan`: `401 @#chan`.
#[test]
fn privmsg_to_at_channel_is_401() {
    let (mut h, [a, b, c, _, _]) = channel();
    assert_eq!(
        cmd(&mut h, c, "PRIVMSG @#c :hi"),
        [format!(":{S} 401 carol @#c :No such nick")]
    );
    assert_eq!(h.take(a), NONE);
    assert_eq!(h.take(b), NONE);
}

#[test]
fn wallchops_errors() {
    let (mut h, [a, _, c, _, e]) = channel();
    let cases = [
        (
            "WALLCHOPS",
            format!(":{S} 411 carol :No recipient given (WALLCHOPS)"),
        ),
        (
            "WALLVOICES",
            format!(":{S} 411 carol :No recipient given (WALLVOICES)"),
        ),
        ("WALLCHOPS #c", format!(":{S} 412 carol :No text to send")),
        ("WALLCHOPS #c :", format!(":{S} 412 carol :No text to send")),
        (
            "WALLCHOPS #nope :x",
            format!(":{S} 403 carol #nope :No such channel"),
        ),
        (
            "WALLCHOPS nick :x",
            format!(":{S} 403 carol nick :No such channel"),
        ),
    ];
    for (line, want) in cases {
        assert_eq!(cmd(&mut h, c, line), [want], "{line}");
    }
    // `+n`: an outsider may not send; 404 names the channel as written.
    cmd(&mut h, a, "MODE #c +n");
    assert_eq!(
        cmd(&mut h, e, "WALLCHOPS #C :x"),
        [format!(":{S} 404 eve #C :Cannot send to channel")]
    );
}

/// `+c`/`+C` filter PRIVMSG and NOTICE only (`ircd_relay.c` 115-131); `m_wallchops` has no such check.
#[test]
fn wallchops_ignores_plus_c() {
    let (mut h, [a, _, c, _, _]) = channel();
    cmd(&mut h, a, "MODE #c +c");
    h.take(c);
    assert!(cmd(&mut h, c, "WALLCHOPS #c :\x0304red").is_empty());
    assert_eq!(
        h.take(a),
        [":carol!carol@192.0.2.3 NOTICE @#c :@ \x0304red"]
    );
}

/// A deaf member gets no channel PRIVMSG, NOTICE or TAGMSG (`SKIP_DEAF`), private messages still.
#[test]
fn deaf_users_get_no_channel_messages() {
    let (mut h, [a, _, c, d, _]) = channel();
    cmd(&mut h, c, "PRIVMSG #c :all");
    assert_eq!(h.take(a), [":carol!carol@192.0.2.3 PRIVMSG #c :all"]);
    assert_eq!(h.take(d), NONE);
    cmd(&mut h, c, "NOTICE #c :all");
    assert_eq!(h.take(d), NONE);
    cmd(&mut h, c, "PRIVMSG dave :you");
    assert_eq!(h.take(d), [":carol!carol@192.0.2.3 PRIVMSG dave :you"]);
}
