//! Channel modes `r D R c C u M Z`, delayed joins and the absence of `&` channels across MODE, JOIN,
//! PART, NAMES, TOPIC and the PRIVMSG/NOTICE relay, on the `channel` harness. Expected lines are IRCu's, from the
//! ircu2 lines cited per test.

use ircu3_node::io::InjectOp;

use crate::commands::tests::channel::*;
use crate::numeric::URLREG;

/// `MODE #c` (324) of `conn`: the mode string and its parameters.
fn modes_of(h: &mut H, conn: crate::server::ConnId) -> String {
    let lines = h.cmd(conn, "MODE #c");
    let l = lines
        .iter()
        .find(|l| l.contains(" 324 "))
        .expect("324")
        .clone();
    l.split(" #c ").nth(1).expect("modes").to_string()
}

/// `channel.c` `mode_parse` 3392-3417: `r D c C u M Z` set and clear like `+i`, echoed by the view diff; `R` is not a
/// local user's to change (3347-3350), silently.
#[test]
fn v6_flags_parse_set_and_echo() {
    let (mut h, a, _, b, _) = H::pair();
    let l = h.cmd(a, "MODE #c +rDcCuM");
    assert_eq!(l, vec![format!("{A} MODE #c +rDcCuM")]);
    assert_eq!(h.take(b), vec![format!("{A} MODE #c +rDcCuM")]);
    let m = &h.chan("#c").expect("#c").modes;
    assert!(
        m.reg_only && m.del_joins && m.no_colour && m.no_ctcp && m.no_part_msgs && m.moderate_noreg
    );
    assert_eq!(modes_of(&mut h, a), "+rDcCuM");
    assert!(h.cmd(a, "MODE #c +R").is_empty(), "+R: no 472, no change");
    assert!(!h.chan("#c").expect("#c").modes.registered);
    assert_eq!(codes(&h.cmd(b, "MODE #c -r")), vec!["482"]);
    assert_eq!(h.cmd(a, "MODE #c -rc"), vec![format!("{A} MODE #c -rc")]);
}

/// `m_join.c` 219-221 and 264-270: `+r` without an account is 477 with IRCu's text and `FEAT_URLREG`; an account
/// joins.
#[test]
fn v6_plus_r_join_is_477() {
    let (mut h, a, _, _, _) = H::pair();
    let (c, sc) = h.client(3, "carol");
    h.cmd(a, "MODE #c +r");
    let l = h.cmd(c, "JOIN #c");
    assert_eq!(
        l,
        vec![format!(
            ":{S} 477 carol #c :Cannot join channel (+r): this channel requires authentication -- you can obtain an \
             account from {URLREG}"
        )]
    );
    h.host_inject(InjectOp::Account {
        session: sc,
        account: "carol".into(),
        id: 0,
        flags: None,
    });
    h.cmd(c, "JOIN #c");
    assert!(h.member("#c", sc));
}

/// `m_join.c` 224-225, `s_err.c` 973: `+Z` without TLS is 469 `Cannot join channel (+Z)`.
#[test]
fn v6_plus_capital_z_join_is_469_and_shows_z() {
    let (mut h, a, _, _, _) = H::pair();
    h.cmd(a, "MODE #c +Z");
    let (c, _) = h.client(3, "carol");
    assert_eq!(
        h.cmd(c, "JOIN #c"),
        vec![format!(":{S} 469 carol #c :Cannot join channel (+Z)")]
    );
    // `channel_modes` 947-950: alice and bob are not on TLS, so a local client sees `z`.
    assert_eq!(modes_of(&mut h, a), "+z");
}

/// `+M` (`member_can_send_to_channel` 802-804): a member without an account cannot speak (404) unless voiced.
#[test]
fn v6_plus_capital_m_needs_an_account_to_speak() {
    let (mut h, a, _, b, sb) = H::pair();
    h.cmd(a, "MODE #c +M");
    h.take(b);
    assert_eq!(codes(&h.cmd(b, "PRIVMSG #c :hi")), vec!["404"]);
    h.host_inject(InjectOp::Account {
        session: sb,
        account: "bob".into(),
        id: 0,
        flags: None,
    });
    assert!(h.cmd(b, "PRIVMSG #c :hi").is_empty());
    assert!(has(&h.take(a), "PRIVMSG #c :hi"));
}

/// `ircd_relay.c` 115-131 and 176-192: `+c` refuses colour and ESC, `+C` CTCP but ACTION, with 404 for PRIVMSG and
/// NOTICE alike; TAGMSG carries no text.
#[test]
fn v6_plus_c_and_plus_capital_c_filter_messages() {
    let (mut h, a, _, b, _) = H::pair();
    h.cmd(a, "MODE #c +cC");
    h.take(b);
    assert_eq!(codes(&h.cmd(b, "PRIVMSG #c :\x034red")), vec!["404"]);
    assert_eq!(codes(&h.cmd(b, "NOTICE #c :\x1b[1mbold")), vec!["404"]);
    assert_eq!(codes(&h.cmd(b, "PRIVMSG #c :\x01VERSION\x01")), vec!["404"]);
    assert!(h.cmd(b, "PRIVMSG #c :\x01ACTION waves\x01").is_empty());
    assert!(h.cmd(b, "PRIVMSG #c :plain").is_empty());
    let seen = h.take(a);
    assert_eq!(seen.len(), 2, "{seen:?}");
}

/// `m_part.c` 163-166: on a `+u` channel every PART reason is dropped, on a `+c` one a coloured reason.
#[test]
fn v6_part_reasons_follow_plus_u_and_plus_c() {
    let (mut h, a, _, b, _) = H::pair();
    h.cmd(a, "MODE #c +c");
    h.take(b);
    h.cmd(b, "PART #c :\x034bye");
    assert_eq!(h.take(a), vec![format!("{B} PART #c")]);
    h.cmd(b, "JOIN #c");
    h.take(a);
    h.cmd(b, "PART #c :plain bye");
    assert_eq!(h.take(a), vec![format!("{B} PART #c :plain bye")]);
    h.cmd(b, "JOIN #c");
    h.cmd(a, "MODE #c +u");
    h.take(a);
    h.cmd(b, "PART #c :plain bye");
    assert_eq!(h.take(a), vec![format!("{B} PART #c")]);
}

/// `+D`: a join is delayed (`channel.c` 3705); NAMES leaves the member out but for itself and `NAMES -D` lists it in
/// 355 (`m_names.c` 161-165, 193); `-D` with the member still hidden shows `+d` (1711-1716).
#[test]
fn v6_delayed_join_names_and_derived_plus_d() {
    let (mut h, a, _, b, _) = H::pair();
    h.cmd(a, "MODE #c +D");
    let (c, sc) = h.client(3, "carol");
    h.cmd(c, "JOIN #c");
    assert!(h.chan("#c").expect("#c").members[&sc].delayed);
    h.take(a);
    let names = h.cmd(a, "NAMES #c");
    assert!(has(&names, " 353 alice = #c :bob @alice"), "{names:?}");
    assert!(!has(&names, "carol"), "{names:?}");
    let del = h.cmd(a, "NAMES -D #c");
    assert_eq!(
        del,
        vec![
            format!(":{S} 355 alice = #c :carol"),
            format!(":{S} 366 alice #c :End of /NAMES list."),
        ]
    );
    assert!(
        has(&h.cmd(c, "NAMES #c"), "carol"),
        "a delayed member sees itself"
    );
    h.cmd(a, "MODE #c -D");
    assert_eq!(modes_of(&mut h, a), "+d");
    let _ = b;
}

/// `ircd_relay.c` `RevealDelayedJoinIfNeeded`: a message from a delayed member reveals it (a `ChannelReveal` before
/// the message); the last reveal clears `+d` (3821-3826).
#[test]
fn v6_message_from_a_delayed_member_reveals_it() {
    let (mut h, a, _, _, _) = H::pair();
    h.cmd(a, "MODE #c +D");
    let (c, sc) = h.client(3, "carol");
    h.cmd(c, "JOIN #c");
    h.cmd(a, "MODE #c -D");
    assert_eq!(modes_of(&mut h, a), "+d");
    h.take(c);
    // Renders the reveal: the member's own `JOIN` and the derived `-d`.
    assert_eq!(
        h.cmd(c, "PRIVMSG #c :hello"),
        vec![
            ":carol!carol@192.0.2.3 JOIN #c".to_string(),
            ":*.testnet MODE #c -d".to_string()
        ]
    );
    assert!(!h.chan("#c").expect("#c").members[&sc].delayed);
    assert!(has(&h.take(a), "PRIVMSG #c :hello"));
    assert_eq!(modes_of(&mut h, a), "+");
}

/// The last delayed member quitting clears `+d` too (`channel.c` 1711-1716 is checked when a member leaves): the
/// members see `-d` though they were never shown it (a narrowed flush still looks at the derived modes).
#[test]
fn v6_the_last_delayed_member_quitting_clears_plus_d() {
    let (mut h, a, _, b, _) = H::pair();
    h.cmd(a, "MODE #c +D");
    let (c, _) = h.client(3, "carol");
    h.cmd(c, "JOIN #c");
    h.cmd(a, "MODE #c -D");
    assert_eq!(modes_of(&mut h, a), "+d");
    h.take(b);
    h.cmd(c, "QUIT :bye");
    assert_eq!(h.take(b), vec![":*.testnet MODE #c -d".to_string()]);
    assert_eq!(modes_of(&mut h, a), "+");
}

/// `m_topic.c` 84-87: a delayed member who changes the topic is revealed.
#[test]
fn v6_topic_by_a_delayed_member_reveals_it() {
    let (mut h, a, _, _, _) = H::pair();
    h.cmd(a, "MODE #c +D");
    let (c, sc) = h.client(3, "carol");
    h.cmd(c, "JOIN #c");
    h.cmd(c, "TOPIC #c :news");
    let chan = h.chan("#c").expect("#c");
    assert!(!chan.members[&sc].delayed);
    assert_eq!(chan.topic.as_ref().map(|t| t.text.as_str()), Some("news"));
}

/// No `&` channels: every command answers as ircu2 with `FEAT_LOCAL_CHANNELS`
/// off, where `&x` is a channel name (`IsChannelName`, `channel.h` 141-143) that never exists. Texts: `s_err.c` 841
/// (403), 767 (366), 665 (315), 681 (323).
#[test]
fn v6_has_no_local_channels() {
    let (mut h, a, _, b, _) = H::pair();
    let no_such = |name: &str| vec![format!(":{S} 403 alice {name} :No such channel")];
    // `m_join.c` 177-181: `&` with local channels off is 403; nothing is created.
    assert_eq!(h.cmd(a, "JOIN &Local"), no_such("&Local"));
    assert!(h.chan("&local").is_none());
    assert!(
        h.server
            .state()
            .channels
            .keys()
            .all(|k| !k.starts_with('&'))
    );
    // `ircd_relay.c` 97-99 (`relay_channel_message`): 403.
    assert_eq!(h.cmd(a, "PRIVMSG &Local :hi"), no_such("&Local"));
    // `ircd_relay.c` 161-162 (`relay_channel_notice`): silently dropped.
    assert!(h.cmd(a, "NOTICE &Local :hi").is_empty());
    // `m_mode.c` 115-122: no channel and no such user: 403.
    assert_eq!(h.cmd(a, "MODE &Local"), no_such("&Local"));
    assert_eq!(h.cmd(a, "MODE &Local +m"), no_such("&Local"));
    // `m_topic.c` 127-130.
    assert_eq!(h.cmd(a, "TOPIC &Local"), no_such("&Local"));
    assert_eq!(h.cmd(a, "TOPIC &Local :t"), no_such("&Local"));
    // `m_part.c` 146-150.
    assert_eq!(h.cmd(a, "PART &Local"), no_such("&Local"));
    // `m_kick.c` 123-124.
    assert_eq!(h.cmd(a, "KICK &Local bob"), no_such("&Local"));
    // `m_invite.c` 148-152.
    assert_eq!(h.cmd(a, "INVITE bob &Local"), no_such("&Local"));
    // `m_wallchops.c` 118-141.
    assert_eq!(h.cmd(a, "WALLCHOPS &Local :hi"), no_such("&Local"));
    // `m_names.c` 314-335: no channel, only 366.
    assert_eq!(
        h.cmd(a, "NAMES &Local"),
        vec![format!(":{S} 366 alice &Local :End of /NAMES list.")]
    );
    // `m_list.c` 408-419: an unknown name is skipped.
    assert!(!has(&h.cmd(a, "LIST &Local"), " 322 "));
    // `m_who.c` 325: no channel; the name matches nobody, only 315.
    assert_eq!(
        h.cmd(a, "WHO &Local"),
        vec![format!(":{S} 315 alice &Local :End of /WHO list.")]
    );
    assert!(h.take(b).is_empty(), "bob saw nothing");
}
