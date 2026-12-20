//! `MODE` tests on the `channel` harness.

use super::super::*;
use crate::commands::tests::channel::*;
use ircu3_core::hlc::Stamp;
use ircu3_core::rules;
use ircu3_core::state::{ChannelModes, ListEntry, Membership};
use std::collections::BTreeMap;

#[test]
fn private_channel_lists_are_shown_to_anyone_as_ircu() {
    let (mut h, a, _, b, _) = H::pair();
    h.set_exceptions(1, true);
    let (c, _) = h.client(3, "carol");
    h.cmd(a, "MODE #c +p+b bad!*@*");
    h.take(b);
    // IRCu's send_ban_list has no membership check.
    assert_eq!(codes(&h.cmd(c, "MODE #c")), vec!["324", "329"]);
    assert_eq!(codes(&h.cmd(c, "MODE #c b")), vec!["367", "368"]);
    assert_eq!(codes(&h.cmd(c, "MODE #c be")), vec!["367", "368", "349"]);
    assert_eq!(codes(&h.cmd(c, "TOPIC #c")), vec!["331"]);
    assert_eq!(codes(&h.cmd(b, "MODE #c b")), vec!["367", "368"]);
    assert_eq!(codes(&h.cmd(b, "MODE #c e")), vec!["349"]);
}

#[test]
fn ban_masks_are_cut_and_unclean_ones_skipped() {
    let (mut h, a, _, _, _) = H::pair();
    h.set_exceptions(1, true);
    assert_eq!(h.cmd(a, "MODE #c +e :a\x01b"), Vec::<String>::new());
    assert!(h.chan("#c").expect("#c").excepts.is_empty());
    // IRCu: cut at the first space, then pretty_mask truncates the nick to NICKLEN.
    assert!(has(&h.cmd(a, "MODE #c +b :a b"), "MODE #c +b a!*@*"));
    let long = format!("{}!*@*", "x".repeat(100));
    let cut = format!("{}!*@*", "x".repeat(NICKLEN));
    assert!(has(
        &h.cmd(a, &format!("MODE #c +b {long}")),
        &format!("MODE #c +b {cut}")
    ));
    assert!(has(
        &h.cmd(a, "MODE #c +b *.example.com"),
        "MODE #c +b *!*@*.example.com"
    ));
}

#[test]
fn mode_query() {
    let (mut h, a, _, b, _) = H::pair();
    let created = h.chan("#c").expect("#c").created.wall_ms / 1000;
    assert_eq!(
        h.cmd(b, "MODE #c"),
        vec![
            format!(":{S} 324 bob #c +"),
            format!(":{S} 329 bob #c {created}"),
        ]
    );
    h.cmd(a, "MODE #c +lk 5 sekrit");
    h.take(b);
    // `channel.c` `channel_modes`: `l` before `k`, the key itself only to channel operators, `*` to anyone else.
    let l = h.cmd(a, "MODE #C");
    assert_eq!(
        l[0],
        format!(":{S} 324 alice #c +lk 5 sekrit"),
        "channel operators see the key"
    );
    let l = h.cmd(b, "MODE #C");
    assert_eq!(l[0], format!(":{S} 324 bob #c +lk 5 *"), "members do not");
    let (c, _) = h.client(3, "carol");
    let l = h.cmd(c, "MODE #c");
    assert_eq!(
        l[0],
        format!(":{S} 324 carol #c +lk 5 *"),
        "nor do non-members"
    );
    h.cmd(a, "MODE #c -l");
    let l = h.cmd(c, "MODE #c");
    assert_eq!(l[0], format!(":{S} 324 carol #c +k *"));
    assert_eq!(codes(&h.cmd(c, "MODE #nope")), vec!["403"]);
    assert_eq!(codes(&h.cmd(c, "MODE")), vec!["461"]);
}

#[test]
fn full_ban_list_is_478_with_ircu_text() {
    let (mut h, a, _, _, _) = H::pair();
    let masks: Vec<String> = (0..rules::MAX_LIST_ENTRIES)
        .map(|i| format!("m{i}!*@*"))
        .collect();
    for chunk in masks.chunks(MAX_MODE_PARAMS) {
        let letters = "b".repeat(chunk.len());
        h.cmd(a, &format!("MODE #c +{letters} {}", chunk.join(" ")));
    }
    assert_eq!(h.chan("#c").expect("#c").bans.len(), 100);
    assert_eq!(
        h.cmd(a, "MODE #c +b new!*@*"),
        vec![format!(
            ":{S} 478 alice #c new!*@* :Channel ban/ignore list is full"
        )]
    );
    assert_eq!(h.chan("#c").expect("#c").bans.len(), 100);
}

#[test]
fn mode_list_queries() {
    let (mut h, a, _, b, _) = H::pair();
    h.set_exceptions(1, true);
    h.cmd(a, "MODE #c +b-b+e bad!*@* x!*@* good!*@*");
    h.take(b);
    let ban = h
        .chan("#c")
        .expect("#c")
        .bans
        .values()
        .next()
        .expect("ban")
        .clone();
    let l = h.cmd(b, "MODE #c +b");
    assert_eq!(
        l,
        vec![
            format!(
                ":{S} 367 bob #c bad!*@* alice {}",
                ban.set_at.wall_ms / 1000
            ),
            format!(":{S} 368 bob #c :End of Channel Ban List"),
        ]
    );
    assert_eq!(
        h.cmd(b, "MODE #c e"),
        vec![
            format!(":{S} 348 bob #c good!*@*"),
            format!(":{S} 349 bob #c :End of Channel Exception List"),
        ]
    );
    assert_eq!(
        codes(&h.cmd(b, "MODE #c bbe")),
        vec!["367", "368", "348", "349"]
    );
}

/// `mode_process_bans` links each new ban in at the head of the list, so `367` lists the newest first, to a member
/// (from its shown view) and to anyone else (from the state) alike.
#[test]
fn ban_list_is_newest_first() {
    let (mut h, a, _, b, _) = H::pair();
    for mask in ["first!*@*", "second!*@*", "a!*@*"] {
        h.cmd(a, &format!("MODE #c +b {mask}"));
    }
    h.take(b);
    let (c, _) = h.client(3, "carol");
    for (who, nick) in [(b, "bob"), (c, "carol")] {
        let masks: Vec<String> = h
            .cmd(who, "MODE #c b")
            .iter()
            .filter(|l| l.contains(" 367 "))
            .map(|l| l.split(' ').nth(4).unwrap_or_default().to_string())
            .collect();
        assert_eq!(masks, ["a!*@*", "second!*@*", "first!*@*"], "{nick}");
    }
}

/// `+b-b x x` on a ban that is set: `apply_ban` drops the `+b` (the equal ban covers it) and the `-b` marks the
/// ban removed, so `mode_process_bans` queues `-b x` alone and the ban goes. `-b+b x x` removes the ban and sets it
/// again, with the new mask, setter and time. The same for an operator's `OPMODE`.
#[test]
fn parse_add_and_remove_of_a_set_ban() {
    let chan = with_bans(["X!*@*".to_string()]);
    for force in [None, Some(rules::LIST_CEILING)] {
        assert_eq!(
            parse_v6(&chan, force, "+b-b x!*@* x!*@*").changes,
            vec![ban("X!*@*", false)],
            "{force:?}"
        );
        assert_eq!(
            parse_v6(&chan, force, "-b+b x!*@* x!*@*").changes,
            vec![ban("X!*@*", false), ban("x!*@*", true)],
            "{force:?}"
        );
    }
    let (mut h, a, _, b, _) = H::pair();
    h.cmd(a, "MODE #c +b bad!*@*");
    h.take(b);
    h.cmd(a, "MODE #c +b-b bad!*@* bad!*@*");
    assert_eq!(h.take(b), vec![format!("{A} MODE #c -b bad!*@*")]);
    assert!(h.chan("#c").expect("#c").bans.is_empty());
}

/// `mode_process_bans` walks the list from its head: the bans a wider one replaces go in list order, newest first.
#[test]
fn parse_replaced_bans_go_newest_first() {
    let mut chan = fixture();
    for (i, mask) in ["a!*@x.example", "b!*@x.example", "c!*@x.example"]
        .into_iter()
        .enumerate()
    {
        let at = [2_000, 3_000, 1_000][i];
        chan.bans.insert(
            mask.into(),
            ListEntry {
                mask: mask.into(),
                set_by: "alice".into(),
                set_at: Stamp {
                    wall_ms: at,
                    ..Stamp::ZERO
                },
            },
        );
    }
    assert_eq!(
        parse_as(&chan, true, "+b *!*@x.example").changes,
        vec![
            ban("b!*@x.example", false),
            ban("a!*@x.example", false),
            ban("c!*@x.example", false),
            ban("*!*@x.example", true),
        ]
    );
}

/// Members are answered from their shown view (what the client was told), non-members from the merged state.
#[test]
fn mode_queries_answer_members_from_the_shown_view() {
    let (mut h, a, _, b, _) = H::pair();
    h.cmd(a, "MODE #c +b bad!*@*");
    h.take(b);
    let ban = h
        .chan("#c")
        .expect("#c")
        .bans
        .values()
        .next()
        .expect("ban")
        .clone();
    // A view not yet flushed (set before each query and put back after it: a flush corrects only what the state
    // changed): bob was shown +m and a ban the merged state no longer has.
    let stale = |h: &mut H, on: bool| {
        let shown = h
            .server
            .client_mut(b)
            .and_then(|c| c.shown.as_mut())
            .and_then(|v| v.channels.get_mut("#c"))
            .expect("bob shown #c");
        shown.modes.moderated = on;
        if on {
            shown.bans.insert("old!*@*".into());
        } else {
            shown.bans.remove("old!*@*");
        }
    };
    stale(&mut h, true);
    let l = h.cmd(b, "MODE #c");
    stale(&mut h, false);
    assert_eq!(l[0], format!(":{S} 324 bob #c +m"), "{l:?}");
    stale(&mut h, true);
    let l = h.cmd(b, "MODE #c b");
    stale(&mut h, false);
    assert_eq!(
        l[..3],
        [
            format!(
                ":{S} 367 bob #c bad!*@* alice {}",
                ban.set_at.wall_ms / 1000
            ),
            format!(":{S} 367 bob #c old!*@*"),
            format!(":{S} 368 bob #c :End of Channel Ban List"),
        ],
        "known entries keep their setter: {l:?}"
    );
    // carol is not a member: the merged state.
    let (c, _) = h.client(3, "carol");
    assert_eq!(h.cmd(c, "MODE #c")[0], format!(":{S} 324 carol #c +"));
    assert_eq!(codes(&h.cmd(c, "MODE #c b")), vec!["367", "368"]);
}

#[test]
fn mode_changes_are_seen_by_both() {
    let (mut h, a, _, b, sb) = H::pair();
    let l = h.cmd(a, "MODE #c +ov bob bob");
    assert_eq!(l, vec![format!("{A} MODE #c +ov bob bob")]);
    assert_eq!(h.take(b), l);
    let m = h.chan("#c").expect("#c").members[&sb];
    assert!(m.op && m.voice);
    let l = h.cmd(a, "MODE #c +m-t");
    assert!(has(&l, "MODE #c "), "{l:?}");
    assert_eq!(h.take(b), l);
    let modes = &h.chan("#c").expect("#c").modes;
    assert!(modes.moderated && !modes.topic_ops);
}

#[test]
fn mode_by_non_op_and_non_member() {
    let (mut h, a, _, b, _) = H::pair();
    assert_eq!(
        h.cmd(b, "MODE #c +mi"),
        vec![format!(":{S} 482 bob #c :You're not channel operator")]
    );
    let (c, _) = h.client(3, "carol");
    assert_eq!(
        h.cmd(c, "MODE #c +m"),
        vec![format!(":{S} 442 carol #c :You're not on that channel")]
    );
    assert!(!h.chan("#c").expect("#c").modes.moderated);
    assert_eq!(h.take(a), Vec::<String>::new());
}

#[test]
fn mode_errors_reach_the_client() {
    let (mut h, a, _, _, _) = H::pair();
    h.client(3, "carol");
    assert_eq!(
        h.cmd(a, "MODE #c +x"),
        vec![format!(":{S} 472 alice x :is unknown mode char to me")]
    );
    assert_eq!(
        h.cmd(a, "MODE #c +k"),
        vec![format!(":{S} 461 alice MODE +k :Not enough parameters")]
    );
    assert_eq!(
        codes(&h.cmd(a, "MODE #c +k :")),
        vec!["461"],
        "+k \"\" is invalid"
    );
    assert!(h.chan("#c").expect("#c").modes.key.is_none());
    assert_eq!(
        h.cmd(a, "MODE #c +k a,b"),
        vec![format!(":{S} 525 alice #c :Key is not well-formed")]
    );
    h.cmd(a, "MODE #c +k one");
    assert_eq!(
        h.cmd(a, "MODE #c +k two"),
        vec![format!(":{S} 467 alice #c :Channel key already set")]
    );
    assert_eq!(codes(&h.cmd(a, "MODE #c -k two")), vec!["467"]);
    assert_eq!(codes(&h.cmd(a, "MODE #c -k")), vec!["461"]);
    assert!(has(&h.cmd(a, "MODE #c -k ONE"), "MODE #c -k"));
    assert!(h.chan("#c").expect("#c").modes.key.is_none());
    assert_eq!(
        h.cmd(a, "MODE #c +o zed"),
        vec![format!(":{S} 401 alice zed :No such nick")]
    );
    assert_eq!(
        h.cmd(a, "MODE #c +v carol"),
        vec![format!(
            ":{S} 441 alice carol #c :They aren't on that channel"
        )]
    );
}

#[test]
fn mode_without_change_injects_nothing() {
    let (mut h, a, _, _, _) = H::pair();
    let before = h.server.node().audit(0).events.len();
    assert_eq!(h.cmd(a, "MODE #c -nt"), Vec::<String>::new());
    assert_eq!(h.cmd(a, "MODE #c +o alice"), Vec::<String>::new());
    assert_eq!(h.server.node().audit(0).events.len(), before);
}

const OP: SessionId = SessionId(1);

const BOB: SessionId = SessionId(2);

const CAROL: SessionId = SessionId(3);

fn fixture() -> Channel {
    Channel {
        name: "#c".into(),
        created: Stamp::ZERO,
        members: [
            (
                OP,
                Membership {
                    op: true,
                    voice: false,
                    delayed: false,
                },
            ),
            (BOB, Membership::default()),
        ]
        .into(),
        // A +nt channel, so removals have something to remove.
        modes: ChannelModes {
            no_external: true,
            topic_ops: true,
            ..rules::DEFAULT_CHANNEL_MODES
        },
        topic: None,
        bans: BTreeMap::new(),
        excepts: BTreeMap::new(),
        invites: Default::default(),
    }
}

fn resolve(nick: &str) -> Option<(SessionId, String)> {
    match casefold_rfc1459(nick).as_str() {
        "alice" => Some((OP, "alice".into())),
        "bob" => Some((BOB, "bob".into())),
        "carol" => Some((CAROL, "carol".into())),
        _ => None,
    }
}

fn parse_as(chan: &Channel, op: bool, args: &str) -> ParsedModes {
    let params: Vec<String> = args.split(' ').map(str::to_string).collect();
    parse_modes(chan, op, true, &params, resolve)
}

/// `parse` on a network without ban exceptions.
fn parse_no_excepts(args: &str) -> ParsedModes {
    let params: Vec<String> = args.split(' ').map(str::to_string).collect();
    parse_modes(&fixture(), true, false, &params, resolve)
}

fn parse(args: &str) -> ParsedModes {
    parse_as(&fixture(), true, args)
}

fn flag(flag: ChanFlag, on: bool) -> ModeChange {
    ModeChange::Flag { flag, on }
}

fn ban(mask: &str, on: bool) -> ModeChange {
    ModeChange::Ban {
        mask: mask.into(),
        on,
    }
}

fn changes(args: &str) -> Vec<ModeChange> {
    let p = parse(args);
    assert!(p.notes.is_empty(), "{args}: {:?}", p.notes);
    p.changes
}

#[test]
fn parse_flags_and_signs() {
    use ChanFlag::*;
    assert_eq!(changes("+m"), vec![flag(Moderated, true)]);
    assert_eq!(
        changes("m"),
        vec![flag(Moderated, true)],
        "+ is the default"
    );
    // Removals first, then additions; changes to the current value dropped.
    assert_eq!(
        changes("+mi-t+n"),
        vec![
            flag(TopicOps, false),
            flag(Moderated, true),
            flag(InviteOnly, true)
        ]
    );
    assert_eq!(changes("+nt"), vec![]);
    assert_eq!(changes("-n+n"), vec![], "last sign wins");
    assert_eq!(changes("+m-m"), vec![]);
    assert_eq!(changes("+-+-s"), vec![], "-s of an unset flag");
    assert_eq!(changes("+p"), vec![flag(Private, true)]);
}

#[test]
fn parse_secret_and_private_exclude_each_other() {
    use ChanFlag::*;
    let mut chan = fixture();
    chan.modes.private = true;
    assert_eq!(
        parse_as(&chan, true, "+s").changes,
        vec![flag(Private, false), flag(Secret, true)]
    );
    assert_eq!(parse("+ps").changes, vec![flag(Secret, true)]);
}

#[test]
fn parse_op_and_voice() {
    assert_eq!(
        changes("+o bob"),
        vec![ModeChange::Op {
            target: BOB,
            on: true
        }]
    );
    assert_eq!(
        changes("+v-o bob ALICE"),
        vec![
            ModeChange::Voice {
                target: BOB,
                on: true
            },
            ModeChange::Op {
                target: OP,
                on: false
            },
        ]
    );
    assert_eq!(changes("+o alice"), vec![], "already op");
    assert_eq!(changes("-v bob"), vec![], "not voiced");
    assert_eq!(changes("+o"), vec![], "missing parameter: silently nothing");
    let p = parse("+oo zed carol");
    assert_eq!(
        p.notes,
        vec![
            ModeNote::NoSuchNick("zed".into()),
            ModeNote::NotOnChannel("carol".into())
        ]
    );
    assert!(p.changes.is_empty());
}

#[test]
fn parse_key() {
    assert_eq!(
        changes("+k sekrit"),
        vec![ModeChange::Key(Some("sekrit".into()))]
    );
    assert_eq!(parse("+k").notes, vec![ModeNote::NeedMoreParams("MODE +k")]);
    assert_eq!(parse("-k").notes, vec![ModeNote::NeedMoreParams("MODE -k")]);
    assert_eq!(
        parse("+k ").notes,
        vec![ModeNote::NeedMoreParams("MODE +k")],
        "+k \"\""
    );
    for bad in [":x", "a,b", "a\u{1}b", &"k".repeat(KEYLEN + 1)] {
        let p = parse_modes(
            &fixture(),
            true,
            true,
            &["+k".into(), bad.to_string()],
            resolve,
        );
        assert_eq!(p.notes, vec![ModeNote::InvalidKey], "{bad:?}");
        assert!(p.changes.is_empty());
    }
    assert_eq!(changes(&format!("+k {}", "k".repeat(KEYLEN))).len(), 1);
    let mut chan = fixture();
    chan.modes.key = Some("Old".into());
    let p = parse_as(&chan, true, "+k new");
    assert_eq!(p.notes, vec![ModeNote::KeySet]);
    assert_eq!(
        parse_as(&chan, true, "-k wrong").notes,
        vec![ModeNote::KeySet]
    );
    assert_eq!(
        parse("-k any").notes,
        vec![ModeNote::KeySet],
        "no key to remove"
    );
    assert_eq!(
        parse_as(&chan, true, "-k OLD").changes,
        vec![ModeChange::Key(None)],
        "case-insensitive"
    );
    // Removing then adding is allowed; adding then removing is not.
    assert_eq!(
        parse_as(&chan, true, "-k+k old new").changes,
        vec![ModeChange::Key(None), ModeChange::Key(Some("new".into()))]
    );
    assert_eq!(changes("+k-k a a"), vec![ModeChange::Key(Some("a".into()))]);
}

#[test]
fn parse_limit() {
    assert_eq!(changes("+l 10"), vec![ModeChange::Limit(Some(10))]);
    assert_eq!(
        changes("+l 7x"),
        vec![ModeChange::Limit(Some(7))],
        "strtoul"
    );
    assert_eq!(parse("+l").notes, vec![ModeNote::NeedMoreParams("MODE +l")]);
    assert_eq!(changes("+l 0"), vec![]);
    assert_eq!(changes("+l abc"), vec![]);
    assert_eq!(changes("+l 4294967295"), vec![], "negative as a C int");
    assert_eq!(changes("-l"), vec![], "no limit to remove");
    assert_eq!(
        changes("+ll 5 6"),
        vec![ModeChange::Limit(Some(5))],
        "once per command"
    );
    let mut chan = fixture();
    chan.modes.limit = Some(5);
    assert_eq!(parse_as(&chan, true, "+l 5").changes, vec![], "same limit");
    // -l takes no parameter.
    assert_eq!(
        parse_as(&chan, true, "-l+o bob").changes,
        vec![
            ModeChange::Limit(None),
            ModeChange::Op {
                target: BOB,
                on: true
            }
        ]
    );
}

#[test]
fn parse_bans_and_excepts() {
    assert_eq!(changes("+b bob"), vec![ban("bob!*@*", true)], "pretty mask");
    assert_eq!(changes("+b *@h"), vec![ban("*!*@h", true)]);
    assert_eq!(changes("+b n!u"), vec![ban("n!u@*", true)]);
    assert_eq!(changes("+b a!b@c"), vec![ban("a!b@c", true)]);
    assert_eq!(
        changes("+e x!*@*"),
        vec![ModeChange::Except {
            mask: "x!*@*".into(),
            on: true
        }]
    );
    assert_eq!(changes("-b x!*@*"), vec![], "not set");
    let mut chan = fixture();
    chan.bans.insert(
        "x!*@*".into(),
        ListEntry {
            mask: "X!*@*".into(),
            set_by: "alice".into(),
            set_at: Stamp::ZERO,
        },
    );
    assert_eq!(
        parse_as(&chan, true, "-b X!*@*").changes,
        vec![ban("X!*@*", false)]
    );
    assert_eq!(
        parse_as(&chan, true, "+b x!*@*").changes,
        vec![],
        "already set"
    );
    let p = parse_modes(&fixture(), true, true, &["+b".into(), ":x".into()], resolve);
    assert_eq!(p.notes, vec![ModeNote::NeedMoreParams("MODE +b")]);
}

#[test]
fn parse_skips_unclean_and_long_masks() {
    let ctl = parse_modes(
        &fixture(),
        true,
        true,
        &["+b".into(), "a\u{1}b".into()],
        resolve,
    );
    assert_eq!(ctl, ParsedModes::default(), "control char");
    // IRCu cuts the argument at its first space.
    let p = parse_modes(
        &fixture(),
        true,
        true,
        &["+b".into(), "a b".into()],
        resolve,
    );
    assert_eq!(p.changes, vec![ban("a!*@*", true)], "space: cut");
    // A long mask is truncated by pretty_mask, never skipped.
    let long = "x".repeat(200);
    assert_eq!(
        changes(&format!("+b {long}")),
        vec![ban(&format!("{}!*@*", "x".repeat(NICKLEN)), true)],
    );
}

#[test]
fn parse_without_exceptions_treats_e_as_unknown() {
    // IRCu: `e` is unknown and takes no parameter, so the mask left over starts a new mode string.
    let p = parse_no_excepts("+e x!*@*");
    assert_eq!(p.changes, vec![]);
    assert_eq!(
        p.notes,
        vec![
            ModeNote::Unknown('e'),
            ModeNote::Unknown('x'),
            ModeNote::Unknown('!'),
            ModeNote::Unknown('*'),
            ModeNote::Unknown('@'),
            ModeNote::Unknown('*'),
        ]
    );
    assert_eq!(parse_no_excepts("e").notes, vec![ModeNote::Unknown('e')]);
    assert_eq!(
        parse_no_excepts("be").notes,
        vec![ModeNote::ListBans, ModeNote::Unknown('e')]
    );
    assert_eq!(
        parse_no_excepts("+b-e x!*@*").changes,
        vec![ban("x!*@*", true)],
        "the mask goes to +b"
    );
}

#[test]
fn parse_list_queries() {
    assert_eq!(parse("b").notes, vec![ModeNote::ListBans]);
    assert_eq!(parse("+b").notes, vec![ModeNote::ListBans]);
    assert_eq!(parse("bb").notes, vec![ModeNote::ListBans], "once");
    assert_eq!(
        parse("be").notes,
        vec![ModeNote::ListBans, ModeNote::ListExcepts]
    );
    assert_eq!(
        parse_as(&fixture(), false, "b").notes,
        vec![ModeNote::ListBans],
        "anyone may list"
    );
}

#[test]
fn parse_full_list() {
    let mut chan = fixture();
    for i in 0..rules::MAX_LIST_ENTRIES {
        let mask = format!("m{i}!*@*");
        chan.bans.insert(
            mask.clone(),
            ListEntry {
                mask,
                set_by: "alice".into(),
                set_at: Stamp::ZERO,
            },
        );
    }
    let p = parse_as(&chan, true, "+b new!*@*");
    assert_eq!(p.notes, vec![ModeNote::ListFull("new!*@*".into())]);
    assert!(p.changes.is_empty());
    // Room for one: the second add of the same command is full.
    chan.bans.remove("m0!*@*");
    let p = parse_as(&chan, true, "+bb a!*@* b!*@*");
    assert_eq!(p.changes, vec![ban("a!*@*", true)]);
    assert_eq!(p.notes, vec![ModeNote::ListFull("b!*@*".into())]);
}

/// `fixture` with `masks` as its bans.
fn with_bans(masks: impl IntoIterator<Item = String>) -> Channel {
    let mut chan = fixture();
    for mask in masks {
        chan.bans.insert(
            casefold_rfc1459(&mask),
            ListEntry {
                mask,
                set_by: "alice".into(),
                set_at: Stamp::ZERO,
            },
        );
    }
    chan
}

/// `parse_as`, or as OPMODE with apply's list cap `force`.
fn parse_v6(chan: &Channel, force: Option<usize>, args: &str) -> ParsedModes {
    let params: Vec<String> = args.split(' ').map(str::to_string).collect();
    parse_modes_as(chan, true, true, force, &params, resolve)
}

/// A local user (ircu2 `channel.c` 3076-3082): `478` once the list would hold more than `MAXBANS` (100)
/// bans or more than `AVBANLEN * MAXBANS` (4000) bytes of masks; a removal in the same command frees room first.
#[test]
fn parse_full_list_v6_counts_entries_and_bytes() {
    let chan = with_bans((0..rules::MAX_LIST_ENTRIES).map(|i| format!("m{i}!*@*")));
    let p = parse_v6(&chan, None, "+b new!*@*");
    assert_eq!(p.notes, vec![ModeNote::ListFull("new!*@*".into())]);
    assert!(p.changes.is_empty());
    let p = parse_v6(&chan, None, "-b+b m0!*@* new!*@*");
    assert!(p.notes.is_empty(), "{:?}", p.notes);
    assert_eq!(p.changes, vec![ban("m0!*@*", false), ban("new!*@*", true)]);
    // 50 bans of 79 bytes (3950): 50 more bytes fit, 51 are full, well under 100 bans.
    let chan = with_bans((0..50).map(|i| format!("*!*@{i:02}{}", "x".repeat(73))));
    let fits = format!("*!*@{}", "y".repeat(46));
    let over = format!("*!*@{}", "z".repeat(47));
    assert!(
        parse_v6(&chan, None, &format!("+b {fits}"))
            .notes
            .is_empty()
    );
    let p = parse_v6(&chan, None, &format!("+b {over}"));
    assert_eq!(p.notes, vec![ModeNote::ListFull(over)]);
    assert!(p.changes.is_empty());
}

/// `apply_ban`: an addition an existing ban covers is dropped silently, one that covers bans replaces
/// them (their removals first), and `-b` takes every ban it covers. The list changes stand where the first was.
#[test]
fn parse_overlapping_bans_v6() {
    let chan = with_bans(["*!*@a.example".to_string(), "nick!*@*".to_string()]);
    let p = parse_v6(&chan, None, "+b x!*@a.example");
    assert_eq!((p.changes, p.notes), (vec![], vec![]));
    let p = parse_v6(&chan, None, "+mb *.example");
    assert_eq!(
        p.changes,
        vec![
            ban("*!*@a.example", false),
            ban("*!*@*.example", true),
            flag(ChanFlag::Moderated, true),
        ]
    );
    let p = parse_v6(&chan, None, "-b *!*@*");
    assert_eq!(
        p.changes,
        vec![ban("*!*@a.example", false), ban("nick!*@*", false)]
    );
    let p = parse_v6(&chan, None, "+bob a bob b");
    assert_eq!(
        p.changes,
        vec![
            ban("a!*@*", true),
            ban("b!*@*", true),
            ModeChange::Op {
                target: BOB,
                on: true
            },
        ]
    );
}

/// OPMODE is not limited by IRCu's `MAXBANS` (`channel.c` 3076: not for `MODEBUF_DEST_OPMODE`), only by apply's cap.
#[test]
fn parse_opmode_lists_are_limited_by_the_cap_only() {
    let chan = with_bans((0..150).map(|i| format!("m{i}!*@*")));
    // Past MAXBANS (150 bans) and the local byte budget is no limit here.
    let long = format!("*!*@{}", "x".repeat(HOSTLEN));
    let p = parse_v6(&chan, Some(rules::LIST_CEILING), &format!("+bb new {long}"));
    assert!(p.notes.is_empty(), "{:?}", p.notes);
    assert_eq!(p.changes, vec![ban("new!*@*", true), ban(&long, true)]);
    let p = parse_v6(&chan, Some(151), "+bb a b");
    assert_eq!(p.changes, vec![ban("a!*@*", true)]);
    assert_eq!(p.notes, vec![ModeNote::ListFull("b!*@*".into())]);
}

/// A local user on the server: the 101st ban and a mask past the byte budget are `478`.
#[test]
fn full_ban_list_v6_is_478_for_count_and_length() {
    let (mut h, a, _, _, _) = H::pair();
    let masks: Vec<String> = (0..rules::MAX_LIST_ENTRIES)
        .map(|i| format!("m{i}!*@*"))
        .collect();
    for chunk in masks.chunks(MAX_MODE_PARAMS) {
        let letters = "b".repeat(chunk.len());
        h.cmd(a, &format!("MODE #c +{letters} {}", chunk.join(" ")));
    }
    assert_eq!(h.chan("#c").expect("#c").bans.len(), 100);
    assert_eq!(
        h.cmd(a, "MODE #c +b new!*@*"),
        vec![format!(
            ":{S} 478 alice #c new!*@* :Channel ban/ignore list is full"
        )]
    );
    assert_eq!(h.chan("#c").expect("#c").bans.len(), 100);

    // The byte budget: 59 bans of 67 bytes (a host of `HOSTLEN`, 63) hold 3953 bytes; a 60th long one would make
    // 4020 (> 4000), while a short one still fits.
    let (mut h, a, _, _, _) = H::pair();
    let long = |i: usize| format!("*!*@{i:02}{}", "x".repeat(HOSTLEN - 2));
    let masks: Vec<String> = (0..59).map(long).collect();
    assert!(masks.iter().all(|m| m.len() == 67));
    for chunk in masks.chunks(MAX_MODE_PARAMS) {
        let letters = "b".repeat(chunk.len());
        h.cmd(a, &format!("MODE #c +{letters} {}", chunk.join(" ")));
    }
    assert_eq!(h.chan("#c").expect("#c").bans.len(), 59);
    assert_eq!(
        h.cmd(a, &format!("MODE #c +b {}", long(59))),
        vec![format!(
            ":{S} 478 alice #c {} :Channel ban/ignore list is full",
            long(59)
        )]
    );
    assert_eq!(h.chan("#c").expect("#c").bans.len(), 59);
    assert!(has(&h.cmd(a, "MODE #c +b new"), "MODE #c +b new!*@*"));
}

#[test]
fn parse_unknown_modes_are_472_and_skipped() {
    let p = parse("+xmY");
    assert_eq!(
        p.notes,
        vec![ModeNote::Unknown('x'), ModeNote::Unknown('Y')]
    );
    assert_eq!(p.changes, vec![flag(ChanFlag::Moderated, true)]);
}

/// `channel.c` `mode_parse`: with OPLEVELS off, `A` and `U` from a client are known letters that do nothing and take no
/// parameter (no `472`, and no `482` for a non-operator either).
#[test]
fn parse_apass_and_upass_are_silent_no_ops() {
    let p = parse("+AUl 5");
    assert!(p.notes.is_empty(), "{:?}", p.notes);
    assert_eq!(p.changes, vec![ModeChange::Limit(Some(5))]);
    let p = parse_as(&fixture(), false, "-AU");
    assert!(p.notes.is_empty(), "{:?}", p.notes);
    assert!(p.changes.is_empty());
}

#[test]
fn parse_at_most_six_parameters() {
    let p = parse("+bbbbbbbb a b c d e f g h");
    assert_eq!(p.changes.len(), MAX_MODE_PARAMS);
    assert_eq!(p.changes.last(), Some(&ban("f!*@*", true)));
    assert!(p.notes.is_empty());
    // Parameter-less letters still apply past the budget.
    let p = parse("+bbbbbbm a b c d e f");
    assert_eq!(p.changes.len(), 7);
}

#[test]
fn parse_leftover_parameters_start_a_new_mode_string() {
    assert_eq!(
        changes("+o bob -t"),
        vec![
            ModeChange::Op {
                target: BOB,
                on: true
            },
            flag(ChanFlag::TopicOps, false),
        ]
    );
    assert_eq!(
        changes("+v bob +k key"),
        vec![
            ModeChange::Voice {
                target: BOB,
                on: true
            },
            ModeChange::Key(Some("key".into())),
        ]
    );
}

#[test]
fn parse_as_non_op() {
    let chan = fixture();
    let p = parse_as(&chan, false, "+mo-t bob");
    assert_eq!(p.notes, vec![ModeNote::Denied], "once");
    assert!(p.changes.is_empty());
    assert_eq!(
        parse_as(&chan, false, "+xm").notes,
        vec![ModeNote::Unknown('x'), ModeNote::Denied]
    );
    assert_eq!(
        parse_as(&chan, false, "+k").notes,
        vec![ModeNote::NeedMoreParams("MODE +k")],
        "parameter check before the op check"
    );
    assert_eq!(
        parse_as(&chan, false, "+l 0").notes,
        vec![],
        "a no-op limit is dropped first"
    );
    assert_eq!(
        parse_as(&chan, false, "+o zed").notes,
        vec![ModeNote::Denied]
    );
}

#[test]
fn pretty_masks() {
    assert_eq!(pretty_mask("n"), "n!*@*");
    assert_eq!(pretty_mask("u@h"), "*!u@h");
    assert_eq!(pretty_mask("n!u"), "n!u@*");
    assert_eq!(pretty_mask("n!u@h"), "n!u@h");
}

#[test]
fn pretty_masks_bare_hosts_and_addresses() {
    // A `.` or `:` without `!`/`@` is a host (IRCu case 2).
    assert_eq!(pretty_mask("*.example.com"), "*!*@*.example.com");
    assert_eq!(pretty_mask("1.2.3.4"), "*!*@1.2.3.4");
    assert_eq!(pretty_mask("a:b::"), "*!*@a:b::");
    assert_eq!(pretty_mask("2001:db8::/32"), "*!*@2001:db8::/32");
    // A dot before `!`/`@` is part of the nick or user.
    assert_eq!(pretty_mask("a.b!c"), "a.b!c@*");
    assert_eq!(pretty_mask("a.b@c"), "*!a.b@c");
}

#[test]
fn pretty_masks_odd_shapes_as_ircu() {
    // `@host`: the user part is empty (IRCu writes `*!@host`).
    assert_eq!(pretty_mask("@host"), "*!@host");
    // The host starts after the last `@`, the user after the first `!` before any `@`.
    assert_eq!(pretty_mask("a@b@c"), "*!a@b@c");
    assert_eq!(pretty_mask("n!u!x@h"), "n!u!x@h");
    assert_eq!(pretty_mask("a@b!c@d"), "*!a@b!c@d");
    assert_eq!(pretty_mask("n!"), "n!@*");
    assert_eq!(pretty_mask("!u"), "!u@*");
}

#[test]
fn pretty_masks_truncate_each_part() {
    // The nick is cut at NICKLEN; user and host keep their end, the first kept byte becoming `*`.
    let nick = "n".repeat(NICKLEN + 5);
    assert_eq!(pretty_mask(&nick), format!("{}!*@*", "n".repeat(NICKLEN)));
    assert_eq!(pretty_mask("n!abcdefghijkl@h"), "n!*defghijkl@h");
    assert_eq!(USERLEN, 10);
    let host = format!("{}.example", "h".repeat(HOSTLEN));
    let kept = &host[host.len() - (HOSTLEN - 1)..];
    assert_eq!(pretty_mask(&format!("u@{host}")), format!("*!u@*{kept}"));
    assert_eq!(pretty_mask(&host), format!("*!*@*{kept}"));
    // At the limits nothing is cut.
    let user = "u".repeat(USERLEN);
    assert_eq!(pretty_mask(&format!("n!{user}@h")), format!("n!{user}@h"));
    // Never inside a UTF-8 character.
    let wide = "é".repeat(NICKLEN);
    let cut = pretty_mask(&wide);
    assert!(cut.len() <= NICKLEN + 4, "{cut}");
    assert!(cut.ends_with("!*@*"));
    assert_eq!(pretty_mask("n!ééééééé@h"), "n!*éééé@h");
}

#[test]
fn collapsed_wildcards() {
    assert_eq!(collapse("a**b"), "a*b");
    assert_eq!(collapse("***"), "*");
    assert_eq!(collapse("a*?b"), "a?*b");
    assert_eq!(collapse("*?*?x"), "??*x");
    // `\*` is an escaped `*`: it starts no run, but a run after it collapses.
    assert_eq!(collapse("a\\**b"), "a\\**b");
    assert_eq!(collapse("a\\***b"), "a\\**b");
    assert_eq!(collapse("\\*?"), "\\*?");
    assert_eq!(collapse("x*"), "x*");
    assert_eq!(collapse("n!*@*"), "n!*@*");
}

#[test]
fn ban_masks_are_pretty_and_collapsed() {
    assert_eq!(
        changes("+b *.example.com"),
        vec![ban("*!*@*.example.com", true)]
    );
    assert_eq!(changes("+b 10.0.0.1"), vec![ban("*!*@10.0.0.1", true)]);
    assert_eq!(changes("+b n**!*@*"), vec![ban("n*!*@*", true)]);
}
