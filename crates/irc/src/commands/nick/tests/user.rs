//! `NICK` tests on the `user` harness ([`crate::commands::tests::user`]).

use crate::commands::tests::user::*;
use ircu3_core::event::{ChanFlag, ModeChange};
use ircu3_core::ids::SessionId;

#[test]
fn nick_change_is_shown_to_self_and_to_channel_peers() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    let (c, _) = h.client(3, "carol");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.take(b);
    h.send(a, "NICK alicia");
    assert_eq!(h.nick_of(sa).as_deref(), Some("alicia"));
    let expected = vec![":alice!alice@192.0.2.1 NICK alicia".to_string()];
    assert_eq!(h.take(a), expected);
    assert_eq!(h.take(b), expected);
    assert_eq!(h.take(c), Vec::<String>::new(), "carol shares no channel");
    // Numerics now address the new nick.
    h.send(a, "PRIVMSG nobody :x");
    assert_eq!(
        h.take(a),
        vec![format!(":{S} 401 alicia nobody :No such nick")]
    );
}

#[test]
fn nick_case_change_is_allowed_and_same_nick_is_ignored() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.send(a, "NICK alice");
    assert_eq!(h.take(a), Vec::<String>::new());
    h.send(a, "NICK ALICE");
    assert_eq!(h.nick_of(sa).as_deref(), Some("ALICE"));
    assert_eq!(
        h.take(a),
        vec![":alice!alice@192.0.2.1 NICK ALICE".to_string()]
    );
}

#[test]
fn nick_without_argument_is_431() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.send(a, "NICK");
    assert_eq!(
        h.take(a),
        vec![format!(":{S} 431 alice :No nickname given")]
    );
    h.send(a, "NICK :");
    assert_eq!(
        h.take(a),
        vec![format!(":{S} 431 alice :No nickname given")]
    );
}

#[test]
fn erroneous_nick_is_432() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    for (arg, echo) in [("1abc", "1abc"), ("-x", "-x"), ("$$$", "$$$"), ("~x", "*")] {
        h.send(a, &format!("NICK {arg}"));
        assert_eq!(
            h.take(a),
            vec![format!(":{S} 432 alice {echo} :Erroneous Nickname")],
            "{arg}"
        );
    }
    assert_eq!(h.nick_of(sa).as_deref(), Some("alice"));
}

#[test]
fn nick_keeps_the_valid_prefix() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.send(a, "NICK bob$junk");
    assert_eq!(h.nick_of(sa).as_deref(), Some("bob"));
    // Cut at the network's nick length: IRCu's default 12.
    h.send(a, &format!("NICK {}", "x".repeat(40)));
    assert_eq!(h.nick_of(sa), Some("x".repeat(12)));
}

#[test]
fn nick_in_use_is_433_case_insensitive() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.client(2, "bob");
    h.send(a, "NICK BOB");
    assert_eq!(
        h.take(a),
        vec![format!(":{S} 433 alice BOB :Nickname is already in use.")]
    );
    assert_eq!(h.nick_of(sa).as_deref(), Some("alice"));
    h.remote_user(SessionId(42), "[far]");
    h.send(a, "NICK {FAR}");
    assert!(has(&h.take(a), " 433 alice {FAR} "));
}

#[test]
fn soft_user_nick_is_433() {
    let (mut h, a, sa) = with_soft_far();
    h.send(a, "NICK far");
    assert_eq!(
        h.take(a),
        vec![format!(":{S} 433 alice far :Nickname is already in use.")]
    );
    assert_eq!(h.nick_of(sa).as_deref(), Some("alice"));
}

/// After the Netsplit the nick is free.
#[test]
fn split_user_nick_is_free() {
    let (mut h, a, sa) = with_split_far();
    h.send(a, "NICK far");
    assert_eq!(
        h.take(a),
        vec![":alice!alice@192.0.2.1 NICK far".to_string()]
    );
    assert_eq!(h.nick_of(sa).as_deref(), Some("far"));
}

#[test]
fn nick_change_while_banned_or_moderated_is_437() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#Chan");
    h.join(sb, "#chan");
    h.mode(
        sa,
        "#chan",
        vec![ModeChange::Ban {
            mask: "bob!*@*".into(),
            on: true,
        }],
    );
    h.take(b);
    h.send(b, "NICK robert");
    assert_eq!(
        h.take(b),
        vec![format!(
            ":{S} 437 bob #Chan :Cannot change nickname while banned on channel or channel is moderated"
        )]
    );
    assert_eq!(h.nick_of(sb).as_deref(), Some("bob"));
    // Unbanned but moderated: still refused; voiced: allowed.
    h.mode(
        sa,
        "#chan",
        vec![
            ModeChange::Ban {
                mask: "bob!*@*".into(),
                on: false,
            },
            m(ChanFlag::Moderated, true),
        ],
    );
    h.take(b);
    h.send(b, "NICK robert");
    assert!(has(&h.take(b), " 437 bob #Chan "));
    h.mode(
        sa,
        "#chan",
        vec![ModeChange::Voice {
            target: sb,
            on: true,
        }],
    );
    h.send(b, "NICK robert");
    assert_eq!(h.nick_of(sb).as_deref(), Some("robert"));
    // The op is never blocked.
    h.take(a);
    h.send(a, "NICK alicia");
    assert_eq!(h.nick_of(sa).as_deref(), Some("alicia"));
}

/// `channel.c` `find_no_nickchange_channel`: `+M` or `+r` without an account, and IRCu's full `find_ban` (here a CIDR
/// ban on the address), block a nick change too.
#[test]
fn nick_change_follows_find_no_nickchange_channel() {
    let mut h = H::ready();
    let (_, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    for flag in [ChanFlag::ModerateNoReg, ChanFlag::RegOnly] {
        h.mode(sa, "#c", vec![m(flag, true)]);
        h.take(b);
        h.send(b, "NICK robert");
        assert!(has(&h.take(b), " 437 bob #c "), "{flag:?}");
        h.mode(sa, "#c", vec![m(flag, false)]);
    }
    h.mode(
        sa,
        "#c",
        vec![ModeChange::Ban {
            mask: "*!*@192.0.2.0/24".into(),
            on: true,
        }],
    );
    h.take(b);
    h.send(b, "NICK robert");
    assert!(has(&h.take(b), " 437 bob #c "), "CIDR ban");
    assert_eq!(h.nick_of(sb).as_deref(), Some("bob"));
}

#[test]
fn nick_in_use_is_checked_before_the_ban() {
    let mut h = H::ready();
    let (_, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.mode(sa, "#c", vec![m(ChanFlag::Moderated, true)]);
    h.take(b);
    h.send(b, "NICK alice");
    assert!(has(&h.take(b), " 433 bob alice "));
}
