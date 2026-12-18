use super::*;
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::SessionId;
use ircu3_core::state::Topic;

use crate::view::{ShownChannel, ShownUser};

const OP: Membership = Membership {
    op: true,
    voice: false,
    delayed: false,
};
const VOICE: Membership = Membership {
    op: false,
    voice: true,
    delayed: false,
};
const BOTH: Membership = Membership {
    op: true,
    voice: true,
    delayed: false,
};
const PLAIN: Membership = Membership {
    op: false,
    voice: false,
    delayed: false,
};

fn model(lines: &str) -> ClientModel {
    let mut m = ClientModel::new("me");
    assert_eq!(m.feed(lines.as_bytes()), 0);
    m
}

fn chan<'a>(v: &'a ComparableView, key: &str) -> &'a ComparableChannel {
    v.channels.get(key).expect("channel")
}

fn members(v: &ComparableView, key: &str) -> Vec<(String, Membership)> {
    chan(v, key)
        .members
        .iter()
        .map(|(n, m)| (n.clone(), *m))
        .collect()
}

const JOIN_BURST: &str = ":me!~me@h JOIN #C\r\n\
    :s 332 me #C :the topic\r\n\
    :s 333 me #C bob!~b@h 5\r\n\
    :s 353 me = #C :me @+bob\r\n\
    :s 353 me = #C :+carol @dave\r\n\
    :s 366 me #C :End of /NAMES list.\r\n";

#[test]
fn self_join_burst_builds_channel() {
    let v = model(JOIN_BURST).comparable();
    assert_eq!(v.nick, "me");
    assert_eq!(
        members(&v, "#c"),
        vec![
            ("bob".into(), BOTH),
            ("carol".into(), VOICE),
            ("dave".into(), OP),
            ("me".into(), PLAIN),
        ]
    );
    assert_eq!(chan(&v, "#c").topic.as_deref(), Some("the topic"));
    assert_eq!(chan(&v, "#c").modes, ChannelModes::default());
}

#[test]
fn other_users_join_part_kick_quit() {
    let mut m = model(JOIN_BURST);
    m.feed(
        b":erin!~e@h JOIN #c\r\n\
          :bob!~b@h PART #c :bye\r\n\
          :dave!~d@h KICK #c carol :out\r\n\
          :erin!~e@h QUIT :gone\r\n",
    );
    assert_eq!(
        members(&m.comparable(), "#c"),
        vec![("dave".into(), OP), ("me".into(), PLAIN)]
    );
}

#[test]
fn self_part_and_kick_drop_channel() {
    let mut m = model(JOIN_BURST);
    m.feed(b":me!~me@h JOIN #d\r\n:s 353 me = #d :@me\r\n:s 366 me #d :End\r\n");
    assert_eq!(m.comparable().channels.len(), 2);
    m.feed(b":s KICK #c me :Net merge\r\n");
    assert_eq!(m.comparable().channels.keys().collect::<Vec<_>>(), ["#d"]);
    m.feed(b":me!~me@h PART #d\r\n");
    assert!(m.comparable().channels.is_empty());
}

#[test]
fn nick_changes_rename_everywhere() {
    let mut m = model(JOIN_BURST);
    m.feed(b":me!~me@h NICK zed\r\n:bob!~b@h NICK Robert\r\n");
    let v = m.comparable();
    assert_eq!(v.nick, "zed");
    assert!(chan(&v, "#c").members.contains_key("zed"));
    assert_eq!(chan(&v, "#c").members.get("Robert"), Some(&BOTH));
}

#[test]
fn nick_matching_is_casefolded() {
    let mut m = model(JOIN_BURST);
    m.feed(b":BOB!~b@h NICK bobby\r\n:s MODE #c -o BOBBY\r\n:s KICK #c CAROL :x\r\n");
    let v = m.comparable();
    assert_eq!(chan(&v, "#c").members.get("bobby"), Some(&VOICE));
    assert!(!chan(&v, "#c").members.contains_key("carol"));
}

#[test]
fn nick_swap_collision_resolves_to_longest_holder() {
    // diff's cycle fallback: bob -> carol while carol still holds "carol", then carol -> bob.
    let mut m = model(JOIN_BURST);
    m.feed(b":bob!~b@h NICK carol\r\n:carol!~c@h NICK bob\r\n");
    assert_eq!(
        chan(&m.comparable(), "#c").members.get("carol"),
        Some(&BOTH)
    );
    assert_eq!(chan(&m.comparable(), "#c").members.get("bob"), Some(&VOICE));

    // Without distinguishing hosts the longest holder still wins.
    let mut m = model(JOIN_BURST);
    m.feed(b":bob NICK carol\r\n:carol NICK bob\r\n");
    assert_eq!(
        chan(&m.comparable(), "#c").members.get("carol"),
        Some(&BOTH)
    );
    assert_eq!(chan(&m.comparable(), "#c").members.get("bob"), Some(&VOICE));
}

#[test]
fn mode_lines_update_status_flags_lists() {
    let mut m = model(JOIN_BURST);
    m.feed(
        b":s MODE #c -o+v-v dave me carol\r\n\
          :dave!~d@h MODE #c +imstk-l sekrit\r\n\
          :s MODE #c +l 9\r\n\
          :s MODE #c +bbe *!*@A *!*@b *!*@e\r\n\
          :s MODE #c -b+b *!*@a *!*@x\r\n\
          :s MODE #c -ks *\r\n",
    );
    let v = m.comparable();
    let c = chan(&v, "#c");
    assert_eq!(c.members.get("dave"), Some(&PLAIN));
    assert_eq!(c.members.get("me"), Some(&VOICE));
    assert_eq!(c.members.get("carol"), Some(&PLAIN));
    assert_eq!(
        c.modes,
        ChannelModes {
            invite_only: true,
            moderated: true,
            topic_ops: true,
            limit: Some(9),
            ..ChannelModes::default()
        }
    );
    assert_eq!(
        c.bans,
        BTreeSet::from(["*!*@b".to_string(), "*!*@x".to_string()])
    );
    assert_eq!(c.excepts, BTreeSet::from(["*!*@e".to_string()]));
}

#[test]
fn query_replies_set_modes_and_lists() {
    let mut m = model(JOIN_BURST);
    m.feed(
        b":s MODE #c +i\r\n\
          :s 324 me #c +ntkl key 5\r\n\
          :s 329 me #c 100\r\n\
          :s 367 me #c *!*@b1 op 1\r\n\
          :s 367 me #c *!*@b2\r\n\
          :s 368 me #c :End of Channel Ban List\r\n\
          :s 348 me #c *!*@e1\r\n\
          :s 349 me #c :End of Channel Exception List\r\n",
    );
    let v = m.comparable();
    let c = chan(&v, "#c");
    assert_eq!(
        c.modes,
        ChannelModes {
            no_external: true,
            topic_ops: true,
            // Compared by presence only.
            key: Some("*".into()),
            limit: Some(5),
            ..ChannelModes::default()
        }
    );
    assert_eq!(c.bans.len(), 2);
    assert_eq!(c.excepts, BTreeSet::from(["*!*@e1".to_string()]));
    // An empty list reply clears.
    m.feed(b":s 368 me #c :End\r\n");
    assert!(chan(&m.comparable(), "#c").bans.is_empty());
}

#[test]
fn topic_lines() {
    let mut m = model(JOIN_BURST);
    m.feed(b"@time=2024-01-01T00:00:00.000Z :bob!~b@h TOPIC #c :new topic\r\n");
    assert_eq!(
        chan(&m.comparable(), "#c").topic.as_deref(),
        Some("new topic")
    );
    m.feed(b":s TOPIC #c :\r\n");
    assert_eq!(chan(&m.comparable(), "#c").topic, None);
}

#[test]
fn names_without_multi_prefix_show_highest_only() {
    let m = model(":me!~me@h JOIN #c\r\n:s 353 me = #c :@me @bob +carol\r\n:s 366 me #c :End\r\n");
    assert_eq!(
        members(&m.comparable(), "#c"),
        vec![
            ("bob".into(), OP),
            ("carol".into(), VOICE),
            ("me".into(), OP)
        ]
    );
}

#[test]
fn quit_removes_from_every_channel_and_forgets_user() {
    let mut m = model(JOIN_BURST);
    m.feed(b":me!~me@h JOIN #d\r\n:s 353 me = #d :me bob\r\n:s 366 me #d :End\r\n");
    m.feed(b":bob!~b@h QUIT :*.net *.split\r\n");
    let v = m.comparable();
    assert!(!chan(&v, "#c").members.contains_key("bob"));
    assert!(!chan(&v, "#d").members.contains_key("bob"));
    // A later user called bob is a different user.
    m.feed(b":bob!~x@y JOIN #d\r\n");
    assert_eq!(chan(&m.comparable(), "#d").members.get("bob"), Some(&PLAIN));
}

#[test]
fn welcome_sets_nick_and_garbage_is_counted() {
    let mut m = ClientModel::new("");
    assert_eq!(m.feed(b":s 001 alice :Welcome\r\n\0bad\r\n"), 1);
    assert_eq!(m.nick(), "alice");
}

#[test]
fn lines_for_unknown_channels_are_ignored() {
    let mut m = model(JOIN_BURST);
    let before = m.clone();
    m.feed(
        b":s MODE #zz +o me\r\n:x!y@z JOIN #zz\r\n:s 353 me = #zz :a b\r\n:s 366 me #zz :End\r\n:s MODE me +i\r\n",
    );
    assert_eq!(m.comparable(), before.comparable());
    // Every line above names an unknown channel, except the user mode, which the model does not track.
    assert_eq!(m.ignored(), 4);
}

#[test]
fn ignored_counts_lines_naming_unknown_users_or_channels() {
    let cases: &[&[u8]] = &[
        b":ghost!~g@h PART #C\r\n",
        b":bob!~b@h PART #nope\r\n",
        b":ghost!~g@h QUIT :bye\r\n",
        b":ghost!~g@h NICK spook\r\n",
        b":s KICK #C ghost :r\r\n",
        b":s KICK #nope bob :r\r\n",
        b":s MODE #C +o ghost\r\n",
        b":s MODE #C -v ghost\r\n",
        b":s MODE #nope +m\r\n",
        b":s TOPIC #nope :t\r\n",
        b":s 332 me #nope :t\r\n",
        b":s 324 me #nope +n\r\n",
        b":s 353 me = #nope :a\r\n",
        b":s 366 me #nope :End\r\n",
        b":s 367 me #nope *!*@x\r\n",
        b":s 368 me #nope :End\r\n",
        b":s 348 me #nope *!*@x\r\n",
        b":s 349 me #nope :End\r\n",
        b":x!y@z JOIN #nope\r\n",
        // Tracked commands missing a parameter.
        b":bob!~b@h PART\r\n",
        b":s KICK #C\r\n",
        b":s TOPIC #C\r\n",
        b":s MODE #C\r\n",
        b":bob!~b@h NICK\r\n",
    ];
    for raw in cases {
        let mut m = model(JOIN_BURST);
        let before = m.comparable();
        assert_eq!(m.feed(raw), 0);
        assert_eq!(m.ignored(), 1, "{}", String::from_utf8_lossy(raw));
        assert_eq!(m.comparable(), before, "{}", String::from_utf8_lossy(raw));
    }
}

#[test]
fn applied_and_untracked_lines_are_not_ignored() {
    let mut m = model(JOIN_BURST);
    m.feed(
        b":s 001 me :Welcome\r\n\
          :s 005 me NETWORK=x :are supported by this server\r\n\
          :bob!~b@h PRIVMSG #C :hi\r\n\
          :s NOTICE me :x\r\n\
          :s MODE me +i\r\n\
          :me!~me@h MODE me -i\r\n\
          :s PING :x\r\n\
          :bob!~b@h NICK rob\r\n\
          :s MODE #C +v-o rob dave\r\n\
          :s MODE #C -b *!*@never-set\r\n\
          :s 324 me #C +nt\r\n\
          :s 368 me #C :End of Channel Ban List\r\n\
          :new!~n@h JOIN #C\r\n\
          :new!~n@h PART #C\r\n\
          :carol!~c@h QUIT :bye\r\n\
          :s KICK #C rob :out\r\n\
          :s TOPIC #C :\r\n",
    );
    assert_eq!(m.ignored(), 0);
    assert_eq!(
        members(&m.comparable(), "#c"),
        vec![("dave".into(), PLAIN), ("me".into(), PLAIN)]
    );
}

fn stamp(wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        ..Stamp::ZERO
    }
}

#[test]
fn from_shown_matches_comparable() {
    let me = SessionId(1);
    let bob = SessionId(2);
    let shown = ShownView {
        me,
        users: BTreeMap::from([
            (
                me,
                ShownUser {
                    nick: "Me".into(),
                    ident: "~me".into(),
                    host: "h".into(),
                    server: None,
                    account: None,
                    away: None,
                    realname: String::new(),
                    oper: false,
                },
            ),
            (
                bob,
                ShownUser {
                    nick: "Bob".into(),
                    ident: "~b".into(),
                    host: "h".into(),
                    server: None,
                    account: None,
                    away: None,
                    realname: String::new(),
                    oper: false,
                },
            ),
        ]),
        channels: BTreeMap::from([(
            "#c".to_string(),
            ShownChannel {
                name: "#C".into(),
                created: stamp(1),
                members: BTreeMap::from([(me, OP), (bob, VOICE)]),
                modes: ChannelModes {
                    key: Some("k".into()),
                    ..ChannelModes::default()
                },
                topic: Some(Topic {
                    text: "t".into(),
                    set_by: "x".into(),
                    set_at: stamp(2),
                }),
                bans: BTreeSet::from(["*!*@b".to_string()]),
                excepts: BTreeSet::new(),
                was_deljoins: false,
                tls_insecure: false,
            },
        )]),
    };
    let expected = ComparableView::from(&shown);
    assert_eq!(expected.nick, "Me");
    assert_eq!(
        members(&expected, "#c"),
        vec![("Bob".into(), VOICE), ("Me".into(), OP)]
    );
    assert_eq!(ClientModel::from(&shown).comparable(), expected);
    // The model can follow lines about the seeded users.
    let mut m = ClientModel::from(&shown);
    m.feed(b":Bob!~b@h NICK Rob\r\n");
    assert!(chan(&m.comparable(), "#c").members.contains_key("Rob"));
}
