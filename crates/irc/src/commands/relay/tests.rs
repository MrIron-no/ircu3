//! Message relay tests (PRIVMSG, NOTICE and TAGMSG alike), on the `user` harness ([`crate::commands::tests::user`]).

use super::*;
use crate::commands::tests::user::*;
use crate::config::ServerConfig;
use ircu3_core::event::{ChanFlag, ModeChange};

#[test]
fn privmsg_and_tagmsg_to_an_away_user_get_301_but_notice_does_not() {
    let mut h = H::ready();
    let (a, _) = h.client_caps(1, "alice", "message-tags");
    let (b, _) = h.client(2, "Bob");
    h.send(b, "AWAY :lunch");
    h.take(b);
    h.send(a, "PRIVMSG bob :hi");
    assert_eq!(h.take(a), vec![format!(":{S} 301 alice Bob :lunch")]);
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 PRIVMSG Bob :hi".to_string()]
    );
    h.send(a, "NOTICE bob :hi");
    assert_eq!(h.take(a), Vec::<String>::new());
    h.send(a, "@+typing=active TAGMSG bob");
    assert_eq!(h.take(a), vec![format!(":{S} 301 alice Bob :lunch")]);
    h.send(b, "AWAY");
    h.send(a, "PRIVMSG bob :back?");
    assert_eq!(h.take(a), Vec::<String>::new());
}

#[test]
fn at_most_twenty_distinct_targets() {
    assert_eq!(MAX_TARGETS, 20, "IRCu's MAXTARGETS");
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let ids: Vec<ConnId> = (2..=22).map(|i| h.client(i, &format!("u{i}")).0).collect();
    let targets: Vec<String> = (2..=22).map(|i| format!("u{i}")).collect();
    h.send(a, &format!("PRIVMSG u2,U2,,{} :x", targets.join(",")));
    // IRCu's target throttle: ten targets are free at once (u2..u11), then `439` names the targets
    // that would push the wait past the limit (IRCu stops answering once the wait is too long); the
    // 21st distinct target is cut off before it is looked at.
    let throttled: Vec<String> = h
        .take(a)
        .iter()
        .map(|l| l.split(' ').nth(3).unwrap_or_default().to_string())
        .collect();
    let want_throttled: Vec<String> = (12..=15).map(|i| format!("u{i}")).collect();
    assert_eq!(
        throttled, want_throttled,
        "439 for the first targets past the free ten"
    );
    let got: Vec<usize> = ids.iter().map(|&c| h.take(c).len()).collect();
    let mut want = vec![1; 10];
    want.extend(vec![0; 11]);
    assert_eq!(
        got, want,
        "duplicates fold, ten are free, the rest throttled or cut"
    );
}

#[test]
fn missing_recipient_and_text_are_411_and_412() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.client(2, "bob");
    for cmd in ["PRIVMSG", "NOTICE"] {
        h.send(a, cmd);
        assert_eq!(
            h.take(a),
            vec![format!(":{S} 411 alice :No recipient given ({cmd})")]
        );
        h.send(a, &format!("{cmd} :"));
        assert!(has(&h.take(a), " 411 alice "));
        h.send(a, &format!("{cmd} bob"));
        assert_eq!(h.take(a), vec![format!(":{S} 412 alice :No text to send")]);
        h.send(a, &format!("{cmd} bob :"));
        assert!(has(&h.take(a), " 412 alice "));
    }
}

#[test]
fn privmsg_errors_per_target() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sb, "#Bobs");
    h.mode(sb, "#Bobs", vec![m(ChanFlag::NoExternal, true)]);
    h.take(b);
    h.send(a, "PRIVMSG nobody,#none,#bobs,bob :x");
    assert_eq!(
        h.take(a),
        vec![
            format!(":{S} 401 alice nobody :No such nick"),
            format!(":{S} 403 alice #none :No such channel"),
            format!(":{S} 404 alice #Bobs :Cannot send to channel"),
        ]
    );
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 PRIVMSG bob :x".to_string()],
        "the valid target still gets it"
    );
    let _ = sa;
}

#[test]
fn moderated_and_banned_channels_are_404() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.mode(sa, "#c", vec![m(ChanFlag::Moderated, true)]);
    h.take(a);
    h.take(b);
    h.send(b, "PRIVMSG #c :x");
    assert_eq!(
        h.take(b),
        vec![format!(":{S} 404 bob #c :Cannot send to channel")]
    );
    h.send(a, "PRIVMSG #c :op speaks");
    assert!(has(&h.take(b), "PRIVMSG #c :op speaks"));
    h.mode(
        sa,
        "#c",
        vec![
            m(ChanFlag::Moderated, false),
            ModeChange::Ban {
                mask: "*!*@192.0.2.2".into(),
                on: true,
            },
        ],
    );
    h.take(a);
    h.take(b);
    h.send(b, "PRIVMSG #c :x");
    assert!(has(&h.take(b), " 404 bob #c "));
    assert_eq!(h.take(a), Vec::<String>::new(), "nothing delivered");
}

#[test]
fn split_users_are_401() {
    let (mut h, a, _) = with_split_far();
    h.send(a, "PRIVMSG far :x");
    assert_eq!(h.take(a), vec![format!(":{S} 401 alice far :No such nick")]);
}

/// A soft user (its server cut off, the Netsplit not come) takes messages: no `401`, nothing back.
#[test]
fn soft_users_take_messages() {
    let (mut h, a, _) = with_soft_far();
    h.send(a, "PRIVMSG far :x");
    assert_eq!(h.take(a), Vec::<String>::new());
}

#[test]
fn rate_limited_messages_get_a_notice_also_for_notice() {
    let mut cfg = ServerConfig::new(S, "testnet");
    cfg.msg_rate_limit = true;
    cfg.msg_burst = 1;
    cfg.msg_refill_ms = 60_000;
    let mut h = H::with_cfg(cfg);
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    h.send(a, "PRIVMSG bob :1");
    assert_eq!(h.take(b).len(), 1);
    h.send(a, "PRIVMSG bob :2");
    assert_eq!(
        h.take(a),
        vec![format!(
            ":{S} NOTICE alice :*** Message to bob dropped: sending too fast"
        )]
    );
    h.send(a, "NOTICE bob :3");
    assert!(has(&h.take(a), "dropped: sending too fast"));
    assert_eq!(h.take(b), Vec::<String>::new());
    assert_eq!(h.server.counters().rate_limited, 2);
}

#[test]
fn too_many_tags_are_417() {
    let mut h = H::ready();
    let (a, _) = h.client_caps(1, "alice", "message-tags");
    let (b, _) = h.client(2, "bob");
    let tags: Vec<String> = (0..33).map(|i| format!("+t{i}=v")).collect();
    h.send(a, &format!("@{} PRIVMSG bob :x", tags.join(";")));
    assert_eq!(
        h.take(a),
        vec![format!(":{S} 417 alice :Input line was too long")]
    );
    assert_eq!(h.take(b), Vec::<String>::new());
}

#[test]
fn client_tags_pass_only_from_message_tags_clients() {
    let mut h = H::ready();
    let (a, _) = h.client_caps(1, "alice", "message-tags");
    let (b, _) = h.client_caps(2, "bob", "message-tags");
    let (c, _) = h.client(3, "carol");
    h.send(a, "@+draft/react=lol;label=x;+flag PRIVMSG bob :hi");
    let lb = h.take(b);
    assert_eq!(lb.len(), 1);
    // IRCu's `CLIENTTAGDENY=*`: client-only tags are not relayed.
    assert!(lb[0].starts_with("@msgid="), "{lb:?}");
    assert!(!lb[0].contains("react"), "{lb:?}");
    assert!(!lb[0].contains("label"), "{lb:?}");
    assert!(lb[0].ends_with(" :alice!alice@192.0.2.1 PRIVMSG bob :hi"));
    // carol has no message-tags: her tags are dropped.
    h.send(c, "@+draft/react=lol PRIVMSG bob :yo");
    let lb = h.take(b);
    assert_eq!(lb.len(), 1);
    assert!(lb[0].starts_with("@msgid="), "{lb:?}");
    assert!(!lb[0].contains("react"));
    // And none are shown to her either.
    h.send(a, "@+draft/react=lol PRIVMSG carol :hey");
    assert_eq!(
        h.take(c),
        vec![":alice!alice@192.0.2.1 PRIVMSG carol :hey".to_string()]
    );
}

#[test]
fn unique_targets_folds_and_caps() {
    assert_eq!(
        unique_targets(",a,,B,b,[x],{X},c,d", 4),
        vec!["a", "B", "[x]", "c"]
    );
    assert_eq!(unique_targets("", 4), Vec::<&str>::new());
}

// ---- Receiver user modes at the sender's server ----

/// `+R` (`relay_private_message` 507-510, `relay_private_notice`, `relay_private_tagmsg`): `477` to a PRIVMSG from a
/// user without an account, nothing to a NOTICE, TAGMSG not checked; the target gets neither.
#[test]
fn v6_plus_r_refuses_unauthenticated_private_messages() {
    let mut h = H::ready();
    let (a, _) = h.client_caps(1, "alice", "message-tags");
    let (b, _) = h.client_caps(2, "bob", "message-tags");
    h.send(b, "MODE bob +R\r\nAWAY :away");
    h.take(b);
    h.send(a, "PRIVMSG bob :hi");
    assert_eq!(
        h.take(a),
        vec![format!(
            ":{S} 477 alice bob :You need to be identified to a registered account to contact this user -- you can \
             obtain an account from http://cservice.undernet.org/live/"
        )]
    );
    h.send(a, "NOTICE bob :hi");
    assert_eq!(h.take(a), Vec::<String>::new());
    assert_eq!(h.take(b), Vec::<String>::new());
    h.send(a, "@+typing=active TAGMSG bob");
    assert_eq!(h.take(a), vec![format!(":{S} 301 alice bob :away")]);
    assert!(has(&h.take(b), "TAGMSG bob"));
    // Oneself is exempt.
    h.send(b, "PRIVMSG bob :me");
    assert!(has(&h.take(b), "PRIVMSG bob :me"));
}

/// `+c` (`commonchans_drop` 460-468): a private message from a user sharing no channel is dropped silently (no
/// `301`); sharing one lets it through.
#[test]
fn v6_plus_c_needs_a_common_channel() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    h.send(b, "MODE bob +c\r\nAWAY :away");
    h.take(b);
    for line in ["PRIVMSG bob :hi", "NOTICE bob :hi"] {
        h.send(a, line);
        assert_eq!(h.take(a), Vec::<String>::new(), "{line}");
    }
    assert_eq!(h.take(b), Vec::<String>::new());
    h.send(a, "JOIN #c");
    h.send(b, "JOIN #c");
    h.take(a);
    h.take(b);
    h.send(a, "PRIVMSG bob :hi");
    assert_eq!(h.take(a), vec![format!(":{S} 301 alice bob :away")]);
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 PRIVMSG bob :hi".to_string()]
    );
}
