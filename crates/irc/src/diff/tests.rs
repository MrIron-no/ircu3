use super::*;
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId};
use ircu3_core::merge::{KillReason, MergeOutcome};
use ircu3_core::state::User;

const ME: SessionId = SessionId(1);
const BOB: SessionId = SessionId(2);
const CAROL: SessionId = SessionId(3);
const DAVE: SessionId = SessionId(4);
const NOW: u64 = 1_000;

const OP: Membership = Membership {
    op: true,
    voice: false,
    delayed: false,
};
const PLAIN: Membership = Membership {
    op: false,
    voice: false,
    delayed: false,
};
const VOICE: Membership = Membership {
    op: false,
    voice: true,
    delayed: false,
};

fn stamp(wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(1),
        incarnation: Incarnation(1),
    }
}

fn su(nick: &str) -> ShownUser {
    ShownUser {
        nick: nick.to_string(),
        ident: format!("~{}", nick.to_ascii_lowercase()),
        host: format!("{}.host", nick.to_ascii_lowercase()),
        server: None,
        account: None,
        away: None,
        realname: String::new(),
        oper: false,
    }
}

fn pfx(nick: &str, user: &str) -> Prefix {
    Prefix::User {
        nick: nick.to_string(),
        ident: format!("~{user}"),
        host: format!("{user}.host"),
        account: None,
    }
}

/// `SelfJoin` names entries of [`su`] users.
fn names(entries: &[(Membership, &str)]) -> Vec<NamesEntry> {
    entries
        .iter()
        .map(|(m, n)| {
            let u = su(n);
            NamesEntry {
                status: *m,
                nick: u.nick,
                ident: u.ident,
                host: u.host,
            }
        })
        .collect()
}

/// (status, nick) of names entries.
fn statuses(entries: &[NamesEntry]) -> Vec<(Membership, String)> {
    entries.iter().map(|e| (e.status, e.nick.clone())).collect()
}

fn chan(name: &str, members: &[(SessionId, Membership)]) -> ShownChannel {
    ShownChannel {
        name: name.to_string(),
        created: stamp(10),
        members: members.iter().copied().collect(),
        modes: ChannelModes {
            no_external: true,
            topic_ops: true,
            ..ChannelModes::default()
        },
        topic: None,
        bans: BTreeSet::new(),
        excepts: BTreeSet::new(),
        was_deljoins: false,
        tls_insecure: false,
    }
}

/// [`su`] with the ident and host of the session's first nick (a rename keeps them), for the sessions of the tests.
fn user_of(id: SessionId, nick: &str) -> ShownUser {
    let base = match id {
        ME => "me",
        BOB => "bob",
        CAROL => "carol",
        DAVE => "dave",
        _ => nick,
    };
    ShownUser {
        nick: nick.to_string(),
        ..su(base)
    }
}

/// A view of `me` with the given users and channels.
fn view(users: &[(SessionId, &str)], channels: Vec<ShownChannel>) -> ShownView {
    ShownView {
        me: ME,
        users: users.iter().map(|(id, n)| (*id, user_of(*id, n))).collect(),
        channels: channels
            .into_iter()
            .map(|c| (casefold_rfc1459(&c.name), c))
            .collect(),
    }
}

fn state_user(nick: &str, server: u32) -> User {
    User {
        nick: nick.to_string(),
        ident: format!("~{}", nick.to_ascii_lowercase()),
        host: format!("{}.host", nick.to_ascii_lowercase()),
        owner: OriginId {
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        generation: Generation(0),
        realname: String::new(),
        account: None,
        away: None,
        channels: BTreeSet::new(),
        invisible: false,
        nick_ts: ircu3_core::hlc::Stamp::ZERO,
        hydra: None,
        ip: String::new(),
        umodes: Default::default(),
        oper: None,
        silence: Vec::new(),
        resume: None,
        bot: false,
        account_meta: Default::default(),
        connected_ms: 0,
    }
}

fn run(shown: &ShownView, target: &ShownView, state: &State, hints: &Hints) -> Vec<ClientLine> {
    let visible = BTreeSet::from([ServerId(1)]);
    diff(
        shown,
        target,
        &DiffCtx {
            state,
            visible: &visible,
            hints,
            now_ms: NOW,
            split: Netsplit::Hidden,
        },
    )
}

fn plain(shown: &ShownView, target: &ShownView) -> Vec<ClientLine> {
    run(shown, target, &State::new(), &Hints::default())
}

fn event(wall_ms: u64, payload: Payload) -> Event {
    Event {
        origin: OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        seq: 1,
        stamp: stamp(wall_ms),
        session: None,
        payload,
    }
}

#[test]
fn identical_views_produce_nothing() {
    let v = view(
        &[(ME, "me"), (BOB, "bob")],
        vec![chan("#c", &[(ME, OP), (BOB, PLAIN)])],
    );
    assert!(plain(&v, &v).is_empty());
}

#[test]
fn split_user_quits_with_split_reason() {
    let shown = view(
        &[(ME, "me"), (BOB, "bob")],
        vec![chan("#c", &[(ME, OP), (BOB, PLAIN)])],
    );
    let target = view(&[(ME, "me")], vec![chan("#c", &[(ME, OP)])]);
    let mut state = State::new();
    state.users.insert(BOB, state_user("bob", 2));
    assert_eq!(
        run(&shown, &target, &state, &Hints::default()),
        vec![ClientLine::Quit {
            who: pfx("bob", "bob"),
            reason: SPLIT_REASON.to_string(),
            at_ms: NOW,
        }]
    );
}

#[test]
fn quit_one_line_per_user_across_channels() {
    let shown = view(
        &[(ME, "me"), (BOB, "bob")],
        vec![
            chan("#a", &[(ME, OP), (BOB, PLAIN)]),
            chan("#b", &[(ME, OP), (BOB, PLAIN)]),
        ],
    );
    let target = view(
        &[(ME, "me")],
        vec![chan("#a", &[(ME, OP)]), chan("#b", &[(ME, OP)])],
    );
    let lines = plain(&shown, &target);
    assert_eq!(
        lines,
        vec![ClientLine::Quit {
            who: pfx("bob", "bob"),
            reason: MERGE_REASON.to_string(),
            at_ms: NOW,
        }]
    );
}

#[test]
fn quit_uses_hint_reason_and_stamp() {
    let shown = view(
        &[(ME, "me"), (BOB, "bob")],
        vec![chan("#c", &[(ME, OP), (BOB, PLAIN)])],
    );
    let target = view(&[(ME, "me")], vec![chan("#c", &[(ME, OP)])]);
    let mut state = State::new();
    state.users.insert(BOB, state_user("bob", 2));
    let hints = Hints::from_events(&[event(
        77,
        Payload::UserQuit {
            session: BOB,
            reason: "bye".into(),
        },
    )]);
    assert_eq!(
        run(&shown, &target, &state, &hints),
        vec![ClientLine::Quit {
            who: pfx("bob", "bob"),
            reason: "bye".into(),
            at_ms: 77,
        }]
    );
}

#[test]
fn heal_shows_join_then_server_mode() {
    let shown = view(&[(ME, "me")], vec![chan("#c", &[(ME, PLAIN)])]);
    let target = view(
        &[(ME, "me"), (BOB, "bob"), (CAROL, "carol")],
        vec![chan("#c", &[(ME, PLAIN), (BOB, OP), (CAROL, PLAIN)])],
    );
    assert_eq!(
        plain(&shown, &target),
        vec![
            ClientLine::Join {
                who: pfx("bob", "bob"),
                channel: "#c".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
            ClientLine::Join {
                who: pfx("carol", "carol"),
                channel: "#c".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
            ClientLine::Mode {
                by: Prefix::Server,
                channel: "#c".into(),
                changes: vec![ShownModeChange::Op {
                    nick: "bob".into(),
                    on: true,
                }],
                at_ms: NOW,
            },
        ]
    );
}

#[test]
fn renamed_loser_gets_own_nick_line_after_removals() {
    let shown = view(
        &[(ME, "zed"), (BOB, "bob")],
        vec![chan("#c", &[(ME, OP), (BOB, PLAIN)])],
    );
    let target = view(
        &[(ME, "Guest-1234"), (BOB, "bob")],
        vec![chan("#c", &[(ME, OP)])],
    );
    // bob left #c but is still a user in target: an empty-reason Part, then the own rename of step 5.
    assert_eq!(
        plain(&shown, &target),
        vec![
            ClientLine::Part {
                who: pfx("bob", "bob"),
                channel: "#c".into(),
                reason: String::new(),
                at_ms: NOW,
            },
            ClientLine::Nick {
                who: pfx("zed", "me"),
                new_nick: "Guest-1234".into(),
                at_ms: NOW,
            },
        ]
    );
}

#[test]
fn overridden_topic_is_shown_by_server_or_hinted_actor() {
    let mut a = chan("#d", &[(ME, PLAIN), (BOB, OP)]);
    a.topic = Some(Topic {
        text: "A".into(),
        set_by: "me!~me@me.host".into(),
        set_at: stamp(5),
    });
    let mut b = a.clone();
    b.topic = Some(Topic {
        text: "B".into(),
        set_by: "bob!~bob@bob.host".into(),
        set_at: stamp(3),
    });
    let shown = view(&[(ME, "me"), (BOB, "bob")], vec![a]);
    let target = view(&[(ME, "me"), (BOB, "bob")], vec![b]);
    assert_eq!(
        plain(&shown, &target),
        vec![ClientLine::Topic {
            by: Prefix::Server,
            channel: "#d".into(),
            text: "B".into(),
            at_ms: NOW,
        }]
    );
    let hints = Hints::from_events(&[event(
        3,
        Payload::ChannelTopic {
            session: BOB,
            channel: "#D".into(),
            text: "B".into(),
        },
    )]);
    assert_eq!(
        run(&shown, &target, &State::new(), &hints),
        vec![ClientLine::Topic {
            by: pfx("bob", "bob"),
            channel: "#d".into(),
            text: "B".into(),
            at_ms: 3,
        }]
    );
}

#[test]
fn same_topic_text_from_another_setter_is_not_shown() {
    let mut a = chan("#d", &[(ME, PLAIN)]);
    a.topic = Some(Topic {
        text: "same".into(),
        set_by: "x".into(),
        set_at: stamp(5),
    });
    let mut b = a.clone();
    b.topic = Some(Topic {
        text: "same".into(),
        set_by: "y".into(),
        set_at: stamp(9),
    });
    assert!(plain(&view(&[(ME, "me")], vec![a]), &view(&[(ME, "me")], vec![b])).is_empty());
}

#[test]
fn cleared_topic_is_an_empty_topic_line() {
    let mut a = chan("#d", &[(ME, PLAIN)]);
    a.topic = Some(Topic {
        text: "gone".into(),
        set_by: "x".into(),
        set_at: stamp(5),
    });
    let b = chan("#d", &[(ME, PLAIN)]);
    assert_eq!(
        plain(&view(&[(ME, "me")], vec![a]), &view(&[(ME, "me")], vec![b])),
        vec![ClientLine::Topic {
            by: Prefix::Server,
            channel: "#d".into(),
            text: String::new(),
            at_ms: NOW,
        }]
    );
}

#[test]
fn voided_op_and_key_are_a_server_mode() {
    let mut a = chan("#d", &[(ME, OP)]);
    a.modes.key = Some("sekrit".into());
    let b = chan("#d", &[(ME, PLAIN)]);
    assert_eq!(
        plain(&view(&[(ME, "me")], vec![a]), &view(&[(ME, "me")], vec![b])),
        vec![ClientLine::Mode {
            by: Prefix::Server,
            channel: "#d".into(),
            changes: vec![
                ShownModeChange::Key {
                    key: "sekrit".into(),
                    on: false,
                },
                ShownModeChange::Op {
                    nick: "me".into(),
                    on: false,
                },
            ],
            at_ms: NOW,
        }]
    );
}

/// The state change that overrides the client's newer `#d` by B's older one (a merge's wipe) arrives in the same flush as B's `MODE #d +t`. The wipe of the client's op and key (and the burst's `+o`) is the
/// server's, not the `+t` setter's; only `+t` is its.
#[test]
fn mode_hint_owns_only_the_changes_its_event_made() {
    let mut a = chan("#d", &[(ME, OP)]);
    a.modes.key = Some("sekrit".into());
    a.modes.topic_ops = false;
    let b = chan("#d", &[(ME, PLAIN), (BOB, OP)]);
    let hints = Hints::from_events(&[event(
        6,
        Payload::ChannelMode {
            session: BOB,
            channel: "#d".into(),
            changes: vec![ModeChange::Flag {
                flag: ChanFlag::TopicOps,
                on: true,
            }],
        },
    )]);
    let lines = run(
        &view(&[(ME, "me")], vec![a]),
        &view(&[(ME, "me"), (BOB, "bob")], vec![b]),
        &State::new(),
        &hints,
    );
    assert_eq!(
        lines,
        vec![
            ClientLine::Join {
                who: pfx("bob", "bob"),
                channel: "#d".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
            ClientLine::Mode {
                by: Prefix::Server,
                channel: "#d".into(),
                changes: vec![
                    ShownModeChange::Key {
                        key: "sekrit".into(),
                        on: false,
                    },
                    ShownModeChange::Op {
                        nick: "me".into(),
                        on: false,
                    },
                    ShownModeChange::Op {
                        nick: "bob".into(),
                        on: true,
                    },
                ],
                at_ms: NOW,
            },
            ClientLine::Mode {
                by: pfx("bob", "bob"),
                channel: "#d".into(),
                changes: vec![ShownModeChange::Flag {
                    flag: ChanFlag::TopicOps,
                    on: true,
                }],
                at_ms: 6,
            },
        ]
    );
}

/// Two users' MODEs on one channel in one flush: each user's line has its own changes, in event order.
#[test]
fn mode_hints_of_two_actors_are_two_lines() {
    let a = chan("#d", &[(ME, PLAIN), (BOB, OP), (CAROL, OP)]);
    let mut b = a.clone();
    b.modes.moderated = true;
    b.modes.invite_only = true;
    b.modes.key = Some("k".into());
    let users = [(ME, "me"), (BOB, "bob"), (CAROL, "carol")];
    let hints = Hints::from_events(&[
        event(
            7,
            Payload::ChannelMode {
                session: CAROL,
                channel: "#d".into(),
                changes: vec![
                    ModeChange::Flag {
                        flag: ChanFlag::InviteOnly,
                        on: true,
                    },
                    ModeChange::Key(Some("k".into())),
                ],
            },
        ),
        event(
            8,
            Payload::ChannelMode {
                session: BOB,
                channel: "#d".into(),
                changes: vec![ModeChange::Flag {
                    flag: ChanFlag::Moderated,
                    on: true,
                }],
            },
        ),
    ]);
    let lines = run(
        &view(&users, vec![a]),
        &view(&users, vec![b]),
        &State::new(),
        &hints,
    );
    assert_eq!(
        lines,
        vec![
            ClientLine::Mode {
                by: pfx("carol", "carol"),
                channel: "#d".into(),
                changes: vec![
                    ShownModeChange::Flag {
                        flag: ChanFlag::InviteOnly,
                        on: true,
                    },
                    ShownModeChange::Key {
                        key: "k".into(),
                        on: true,
                    },
                ],
                at_ms: 7,
            },
            ClientLine::Mode {
                by: pfx("bob", "bob"),
                channel: "#d".into(),
                changes: vec![ShownModeChange::Flag {
                    flag: ChanFlag::Moderated,
                    on: true,
                }],
                at_ms: 8,
            },
        ]
    );
}

/// What applying a change implies is its actor's too: `+s` clears `+p`, `+k` replaces a key (`-k old +k new`), a
/// ban removal matches the stored mask whatever its case.
#[test]
fn mode_hint_owns_the_implied_changes() {
    let mut a = chan("#d", &[(ME, PLAIN), (BOB, OP)]);
    a.modes.private = true;
    a.modes.key = Some("old".into());
    a.bans = BTreeSet::from(["*!*@Evil".to_string()]);
    let mut b = chan("#d", &[(ME, PLAIN), (BOB, OP)]);
    b.modes.secret = true;
    b.modes.key = Some("new".into());
    let users = [(ME, "me"), (BOB, "bob")];
    let hints = Hints::from_events(&[event(
        9,
        Payload::ChannelMode {
            session: BOB,
            channel: "#d".into(),
            changes: vec![
                ModeChange::Flag {
                    flag: ChanFlag::Secret,
                    on: true,
                },
                ModeChange::Key(Some("new".into())),
                ModeChange::Ban {
                    mask: "*!*@evil".into(),
                    on: false,
                },
            ],
        },
    )]);
    let lines = run(
        &view(&users, vec![a]),
        &view(&users, vec![b]),
        &State::new(),
        &hints,
    );
    assert!(
        matches!(&lines[..], [ClientLine::Mode { by, changes, at_ms: 9, .. }]
            if *by == pfx("bob", "bob") && changes.len() == 5),
        "{lines:?}"
    );
}

#[test]
fn mode_actor_hint_used_only_if_in_target_users() {
    let a = chan("#d", &[(ME, PLAIN), (BOB, OP)]);
    let mut b = a.clone();
    b.modes.moderated = true;
    let shown = view(&[(ME, "me"), (BOB, "bob")], vec![a]);
    let target = view(&[(ME, "me"), (BOB, "bob")], vec![b]);
    let moderated = || {
        vec![ModeChange::Flag {
            flag: ChanFlag::Moderated,
            on: true,
        }]
    };
    let hints = Hints::from_events(&[event(
        9,
        Payload::ChannelMode {
            session: BOB,
            channel: "#d".into(),
            changes: moderated(),
        },
    )]);
    let lines = run(&shown, &target, &State::new(), &hints);
    assert!(
        matches!(&lines[..], [ClientLine::Mode { by, at_ms: 9, .. }] if *by == pfx("bob", "bob"))
    );

    let hints = Hints::from_events(&[event(
        9,
        Payload::ChannelMode {
            session: DAVE,
            channel: "#d".into(),
            changes: moderated(),
        },
    )]);
    let lines = run(&shown, &target, &State::new(), &hints);
    assert!(matches!(
        &lines[..],
        [ClientLine::Mode {
            by: Prefix::Server,
            at_ms: 9,
            ..
        }]
    ));
}

/// The changes of `by`'s single mode event `made` on `#d` (members `ME`, `BOB`, `CAROL`), as the one line it is shown.
fn actor_changes(
    by: SessionId,
    a: ShownChannel,
    b: ShownChannel,
    made: Vec<ModeChange>,
) -> Vec<ShownModeChange> {
    let users = [(ME, "me"), (BOB, "bob"), (CAROL, "carol")];
    let hints = Hints::from_events(&[event(
        9,
        Payload::ChannelMode {
            session: by,
            channel: "#d".into(),
            changes: made,
        },
    )]);
    let lines = run(
        &view(&users, vec![a]),
        &view(&users, vec![b]),
        &State::new(),
        &hints,
    );
    let [ClientLine::Mode { changes, .. }] = &lines[..] else {
        panic!("one mode line expected: {lines:?}");
    };
    changes.clone()
}

/// An actor's parameter changes come in the order ircu2's `mode_parse` queues them in its mode buffer (`channel.c`
/// 3594-3617): the limit and key as the command gave them, then the bans, then the member changes as the command gave
/// them, whatever the session ids of the members.
#[test]
fn actor_mode_params_are_in_the_commands_order() {
    use ShownModeChange as C;
    let a = chan("#d", &[(ME, OP), (BOB, PLAIN), (CAROL, PLAIN)]);
    // `MODE #d +ov carol bob`: carol's session id is above bob's.
    let mut b = a.clone();
    b.members.insert(CAROL, OP);
    b.members.insert(BOB, VOICE);
    let made = vec![
        ModeChange::Op {
            target: CAROL,
            on: true,
        },
        ModeChange::Voice {
            target: BOB,
            on: true,
        },
    ];
    let op_carol = C::Op {
        nick: "carol".into(),
        on: true,
    };
    let voice_bob = C::Voice {
        nick: "bob".into(),
        on: true,
    };
    assert_eq!(
        actor_changes(ME, a.clone(), b.clone(), made.clone()),
        vec![op_carol.clone(), voice_bob.clone()]
    );
    // `MODE #d +vo bob carol`.
    assert_eq!(
        actor_changes(ME, a.clone(), b, made.into_iter().rev().collect()),
        vec![voice_bob, op_carol.clone()]
    );
    // `MODE #d +lk 30 key` and `+kl key 30`.
    let mut b = a.clone();
    b.modes.limit = Some(30);
    b.modes.key = Some("key".into());
    let (limit, key) = (
        ModeChange::Limit(Some(30)),
        ModeChange::Key(Some("key".into())),
    );
    let (shown_limit, shown_key) = (
        C::Limit(Some(30)),
        C::Key {
            key: "key".into(),
            on: true,
        },
    );
    assert_eq!(
        actor_changes(ME, a.clone(), b.clone(), vec![limit.clone(), key.clone()]),
        vec![shown_limit.clone(), shown_key.clone()]
    );
    assert_eq!(
        actor_changes(ME, a.clone(), b, vec![key.clone(), limit]),
        vec![shown_key.clone(), shown_limit]
    );
    // `MODE #d +obk carol *!*@x key`: the key is queued while parsing, the ban after it, the member last.
    let mut b = a.clone();
    b.members.insert(CAROL, OP);
    b.modes.key = Some("key".into());
    b.bans.insert("*!*@x".into());
    assert_eq!(
        actor_changes(
            ME,
            a,
            b,
            vec![
                ModeChange::Op {
                    target: CAROL,
                    on: true
                },
                ModeChange::Ban {
                    mask: "*!*@x".into(),
                    on: true
                },
                key,
            ]
        ),
        vec![
            shown_key,
            C::Ban {
                mask: "*!*@x".into(),
                on: true
            },
            op_carol,
        ]
    );
}

#[test]
fn mode_change_order_is_ircu2_modebuf_order() {
    let mut a = chan("#d", &[(ME, OP), (BOB, VOICE), (CAROL, PLAIN)]);
    a.modes.key = Some("old".into());
    a.modes.secret = true;
    a.bans = BTreeSet::from(["*!*@b1".to_string(), "*!*@b2".to_string()]);
    a.excepts = BTreeSet::from(["*!*@e1".to_string()]);
    let mut b = chan(
        "#d",
        &[
            (ME, OP),
            (
                BOB,
                Membership {
                    op: true,
                    voice: false,
                    delayed: false,
                },
            ),
            (CAROL, VOICE),
        ],
    );
    b.modes.key = Some("new".into());
    b.modes.private = true;
    b.modes.invite_only = true;
    b.modes.limit = Some(5);
    b.bans = BTreeSet::from(["*!*@b2".to_string(), "*!*@b3".to_string()]);
    b.excepts = BTreeSet::from(["*!*@e2".to_string()]);
    let users = [(ME, "me"), (BOB, "bob"), (CAROL, "carol")];
    let (a2, b2) = (a.clone(), b.clone());
    let lines = plain(&view(&users, vec![a]), &view(&users, vec![b]));
    let [ClientLine::Mode { changes, .. }] = &lines[..] else {
        panic!("one mode line expected: {lines:?}");
    };
    use ShownModeChange as C;
    // A server's change: every removal, then every addition, each in ircu2's burst order (`m_burst.c` 370-628): flags,
    // the key and limit, the members, then the bans.
    assert_eq!(
        changes,
        &vec![
            C::Flag {
                flag: ChanFlag::Secret,
                on: false
            },
            C::Key {
                key: "old".into(),
                on: false
            },
            C::Voice {
                nick: "bob".into(),
                on: false
            },
            C::Ban {
                mask: "*!*@b1".into(),
                on: false
            },
            C::Except {
                mask: "*!*@e1".into(),
                on: false
            },
            C::Flag {
                flag: ChanFlag::InviteOnly,
                on: true
            },
            C::Flag {
                flag: ChanFlag::Private,
                on: true
            },
            C::Limit(Some(5)),
            C::Key {
                key: "new".into(),
                on: true
            },
            C::Op {
                nick: "bob".into(),
                on: true
            },
            C::Voice {
                nick: "carol".into(),
                on: true
            },
            C::Ban {
                mask: "*!*@b3".into(),
                on: true
            },
            C::Except {
                mask: "*!*@e2".into(),
                on: true
            },
        ]
    );
    // With an actor (whose event made every change) the order is the module docs' alone.
    let hints = Hints::from_events(&[event(
        9,
        Payload::ChannelMode {
            session: ME,
            channel: "#d".into(),
            changes: vec![
                ModeChange::Voice {
                    target: BOB,
                    on: false,
                },
                ModeChange::Op {
                    target: BOB,
                    on: true,
                },
                ModeChange::Voice {
                    target: CAROL,
                    on: true,
                },
                ModeChange::Flag {
                    flag: ChanFlag::InviteOnly,
                    on: true,
                },
                ModeChange::Flag {
                    flag: ChanFlag::Private,
                    on: true,
                },
                ModeChange::Key(Some("new".into())),
                ModeChange::Limit(Some(5)),
                ModeChange::Ban {
                    mask: "*!*@b1".into(),
                    on: false,
                },
                ModeChange::Ban {
                    mask: "*!*@b3".into(),
                    on: true,
                },
                ModeChange::Except {
                    mask: "*!*@e1".into(),
                    on: false,
                },
                ModeChange::Except {
                    mask: "*!*@e2".into(),
                    on: true,
                },
            ],
        },
    )]);
    let lines = run(
        &view(&users, vec![a2]),
        &view(&users, vec![b2]),
        &State::new(),
        &hints,
    );
    let [ClientLine::Mode { changes, .. }] = &lines[..] else {
        panic!("one mode line expected: {lines:?}");
    };
    // With an actor (whose event made every change) the parameters are in the order ircu2's `mode_parse` queues them:
    // the key and limit as the command gave them, the bans, then the members as the command gave them.
    assert_eq!(
        changes,
        &vec![
            C::Flag {
                flag: ChanFlag::InviteOnly,
                on: true
            },
            C::Flag {
                flag: ChanFlag::Secret,
                on: false
            },
            C::Flag {
                flag: ChanFlag::Private,
                on: true
            },
            C::Key {
                key: "old".into(),
                on: false
            },
            C::Key {
                key: "new".into(),
                on: true
            },
            C::Limit(Some(5)),
            C::Ban {
                mask: "*!*@b1".into(),
                on: false
            },
            C::Ban {
                mask: "*!*@b3".into(),
                on: true
            },
            C::Except {
                mask: "*!*@e1".into(),
                on: false
            },
            C::Except {
                mask: "*!*@e2".into(),
                on: true
            },
            C::Voice {
                nick: "bob".into(),
                on: false
            },
            C::Op {
                nick: "bob".into(),
                on: true
            },
            C::Voice {
                nick: "carol".into(),
                on: true
            },
        ]
    );
}

#[test]
fn self_removed_without_hint_is_server_kick_net_merge() {
    let shown = view(
        &[(ME, "me")],
        vec![chan("#c", &[(ME, PLAIN)]), chan("#d", &[(ME, OP)])],
    );
    let target = view(&[(ME, "me")], vec![chan("#c", &[(ME, PLAIN)])]);
    assert_eq!(
        plain(&shown, &target),
        vec![ClientLine::Kick {
            by: Prefix::Server,
            channel: "#d".into(),
            target: "me".into(),
            reason: MERGE_REASON.into(),
            at_ms: NOW,
        }]
    );
}

#[test]
fn self_removed_with_hints_uses_part_or_kick() {
    let shown = view(
        &[(ME, "me"), (BOB, "bob")],
        vec![
            chan("#c", &[(ME, PLAIN), (BOB, OP)]),
            chan("#d", &[(ME, OP)]),
        ],
    );
    let target = view(&[(ME, "me")], vec![]);
    let hints = Hints::from_events(&[
        event(
            5,
            Payload::ChannelKick {
                session: BOB,
                channel: "#C".into(),
                target: ME,
                reason: "out".into(),
            },
        ),
        event(
            6,
            Payload::ChannelPart {
                session: ME,
                channel: "#d".into(),
                reason: "later".into(),
            },
        ),
    ]);
    assert_eq!(
        run(&shown, &target, &State::new(), &hints),
        vec![
            ClientLine::Kick {
                by: pfx("bob", "bob"),
                channel: "#c".into(),
                target: "me".into(),
                reason: "out".into(),
                at_ms: 5,
            },
            ClientLine::Part {
                who: pfx("me", "me"),
                channel: "#d".into(),
                reason: "later".into(),
                at_ms: 6,
            },
        ]
    );
}

#[test]
fn hinted_part_of_last_common_channel_is_a_part_not_a_quit() {
    let shown = view(
        &[(ME, "me"), (BOB, "bob")],
        vec![chan("#c", &[(ME, PLAIN), (BOB, PLAIN)])],
    );
    let target = view(&[(ME, "me")], vec![chan("#c", &[(ME, PLAIN)])]);
    let hints = Hints::from_events(&[event(
        4,
        Payload::ChannelPart {
            session: BOB,
            channel: "#c".into(),
            reason: "cya".into(),
        },
    )]);
    assert_eq!(
        run(&shown, &target, &State::new(), &hints),
        vec![ClientLine::Part {
            who: pfx("bob", "bob"),
            channel: "#c".into(),
            reason: "cya".into(),
            at_ms: 4,
        }]
    );
}

#[test]
fn kicked_member_uses_kick_hint_with_old_nicks() {
    let a = chan("#c", &[(ME, OP), (BOB, PLAIN), (CAROL, OP)]);
    let b = chan("#c", &[(ME, OP), (CAROL, OP)]);
    let shown = view(&[(ME, "me"), (BOB, "bob"), (CAROL, "carol")], vec![a]);
    let target = view(&[(ME, "me"), (CAROL, "carla")], vec![b]);
    let hints = Hints::from_events(&[event(
        8,
        Payload::ChannelKick {
            session: CAROL,
            channel: "#c".into(),
            target: BOB,
            reason: "spam".into(),
        },
    )]);
    assert_eq!(
        run(&shown, &target, &State::new(), &hints),
        vec![
            ClientLine::Kick {
                by: pfx("carol", "carol"),
                channel: "#c".into(),
                target: "bob".into(),
                reason: "spam".into(),
                at_ms: 8,
            },
            ClientLine::Nick {
                who: pfx("carol", "carol"),
                new_nick: "carla".into(),
                at_ms: NOW,
            },
        ]
    );
}

#[test]
fn user_only_in_channels_i_left_gets_no_quit() {
    let shown = view(
        &[(ME, "me"), (BOB, "bob")],
        vec![
            chan("#c", &[(ME, PLAIN)]),
            chan("#d", &[(ME, PLAIN), (BOB, PLAIN)]),
        ],
    );
    let target = view(&[(ME, "me")], vec![chan("#c", &[(ME, PLAIN)])]);
    let lines = plain(&shown, &target);
    assert_eq!(lines.len(), 1);
    assert!(matches!(&lines[0], ClientLine::Kick { channel, .. } if channel == "#d"));
}

#[test]
fn nick_change_comes_before_join_and_join_uses_new_nick() {
    // bob renames to "dave" after the old dave (DAVE) quit; carol joins #c; bob also leaves #x by hint (old nick).
    let shown = view(
        &[(ME, "me"), (BOB, "bob"), (DAVE, "dave")],
        vec![
            chan("#c", &[(ME, PLAIN), (BOB, PLAIN), (DAVE, PLAIN)]),
            chan("#x", &[(ME, PLAIN), (BOB, PLAIN)]),
        ],
    );
    let target = view(
        &[(ME, "me"), (BOB, "dave"), (CAROL, "carol")],
        vec![
            chan("#c", &[(ME, PLAIN), (BOB, PLAIN), (CAROL, PLAIN)]),
            chan("#x", &[(ME, PLAIN)]),
        ],
    );
    let hints = Hints::from_events(&[event(
        2,
        Payload::ChannelPart {
            session: BOB,
            channel: "#x".into(),
            reason: String::new(),
        },
    )]);
    let lines = run(&shown, &target, &State::new(), &hints);
    assert_eq!(
        lines,
        vec![
            ClientLine::Part {
                who: pfx("bob", "bob"),
                channel: "#x".into(),
                reason: String::new(),
                at_ms: 2,
            },
            ClientLine::Quit {
                who: pfx("dave", "dave"),
                reason: MERGE_REASON.into(),
                at_ms: NOW,
            },
            ClientLine::Nick {
                who: pfx("bob", "bob"),
                new_nick: "dave".into(),
                at_ms: NOW,
            },
            ClientLine::Join {
                who: pfx("carol", "carol"),
                channel: "#c".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
        ]
    );
}

#[test]
fn nick_chain_is_ordered_to_avoid_collisions() {
    // bob -> carol while carol -> dave: carol must rename first.
    let c = |ids: &[SessionId]| chan("#c", &ids.iter().map(|i| (*i, PLAIN)).collect::<Vec<_>>());
    let shown = view(
        &[(ME, "me"), (BOB, "bob"), (CAROL, "carol")],
        vec![c(&[ME, BOB, CAROL])],
    );
    let target = view(
        &[(ME, "me"), (BOB, "carol"), (CAROL, "dave")],
        vec![c(&[ME, BOB, CAROL])],
    );
    let nicks: Vec<(String, String)> = plain(&shown, &target)
        .into_iter()
        .map(|l| match l {
            ClientLine::Nick {
                who: Prefix::User { nick, .. },
                new_nick,
                ..
            } => (nick, new_nick),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(
        nicks,
        vec![
            ("carol".to_string(), "dave".to_string()),
            ("bob".to_string(), "carol".to_string())
        ]
    );
}

#[test]
fn nick_case_folding_counts_as_collision() {
    let c = |ids: &[SessionId]| chan("#c", &ids.iter().map(|i| (*i, PLAIN)).collect::<Vec<_>>());
    let shown = view(
        &[(ME, "me"), (BOB, "bob"), (CAROL, "Carol")],
        vec![c(&[ME, BOB, CAROL])],
    );
    let target = view(
        &[(ME, "me"), (BOB, "CAROL"), (CAROL, "x")],
        vec![c(&[ME, BOB, CAROL])],
    );
    let lines = plain(&shown, &target);
    assert!(matches!(&lines[0], ClientLine::Nick { new_nick, .. } if new_nick == "x"));
    assert!(matches!(&lines[1], ClientLine::Nick { new_nick, .. } if new_nick == "CAROL"));
}

#[test]
fn nick_swap_cycle_falls_back_to_session_order() {
    let c = |ids: &[SessionId]| chan("#c", &ids.iter().map(|i| (*i, PLAIN)).collect::<Vec<_>>());
    let shown = view(
        &[(ME, "me"), (BOB, "bob"), (CAROL, "carol")],
        vec![c(&[ME, BOB, CAROL])],
    );
    let target = view(
        &[(ME, "me"), (BOB, "carol"), (CAROL, "bob")],
        vec![c(&[ME, BOB, CAROL])],
    );
    assert_eq!(
        plain(&shown, &target),
        vec![
            ClientLine::Nick {
                who: pfx("bob", "bob"),
                new_nick: "carol".into(),
                at_ms: NOW,
            },
            ClientLine::Nick {
                who: pfx("carol", "carol"),
                new_nick: "bob".into(),
                at_ms: NOW,
            },
        ]
    );
}

#[test]
fn self_join_lists_members_and_topic() {
    let mut c = chan("#New", &[(ME, PLAIN), (BOB, OP), (CAROL, VOICE)]);
    c.modes.secret = true;
    c.topic = Some(Topic {
        text: "hi".into(),
        set_by: "bob!~bob@bob.host".into(),
        set_at: stamp(5),
    });
    let shown = view(&[(ME, "me")], vec![]);
    let target = view(
        &[(ME, "me"), (BOB, "bob"), (CAROL, "carol")],
        vec![c.clone()],
    );
    assert_eq!(
        plain(&shown, &target),
        vec![ClientLine::SelfJoin {
            who: pfx("me", "me"),
            channel: "#New".into(),
            secret: true,
            private: false,
            topic: c.topic.clone(),
            members: names(&[(PLAIN, "me"), (OP, "bob"), (VOICE, "carol")]),
            account: None,
            realname: String::new(),
            at_ms: NOW,
        }]
    );
}

#[test]
fn full_order_of_steps() {
    // me renamed; left #gone; bob parted #c (no hint, still user); carol split; dave renamed; joined #new; erin joined #c.
    let erin = SessionId(5);
    let shown = view(
        &[(ME, "me"), (BOB, "bob"), (CAROL, "carol"), (DAVE, "dave")],
        vec![
            chan(
                "#c",
                &[(ME, PLAIN), (BOB, PLAIN), (CAROL, PLAIN), (DAVE, PLAIN)],
            ),
            chan("#gone", &[(ME, PLAIN)]),
            chan("#keep", &[(ME, PLAIN), (BOB, PLAIN)]),
        ],
    );
    let mut c_new = chan("#c", &[(ME, PLAIN), (DAVE, PLAIN), (erin, PLAIN)]);
    c_new.modes.moderated = true;
    let target = view(
        &[(ME, "me2"), (BOB, "bob"), (DAVE, "dave2"), (erin, "erin")],
        vec![
            c_new,
            chan("#keep", &[(ME, PLAIN), (BOB, PLAIN)]),
            chan("#new", &[(ME, OP)]),
        ],
    );
    let mut state = State::new();
    state.users.insert(CAROL, state_user("carol", 3));
    let kinds: Vec<&str> = run(&shown, &target, &state, &Hints::default())
        .iter()
        .map(|l| match l {
            ClientLine::Nick { .. } => "nick",
            ClientLine::Kick { .. } => "kick",
            ClientLine::Part { .. } => "part",
            ClientLine::Quit { .. } => "quit",
            ClientLine::SelfJoin { .. } => "selfjoin",
            ClientLine::Join { .. } => "join",
            ClientLine::Mode { .. } => "mode",
            ClientLine::Topic { .. } => "topic",
            ClientLine::Account { .. } => "account",
            ClientLine::Away { .. } => "away",
            ClientLine::Realname { .. } => "setname",
            ClientLine::HostChange { .. } => "chghost",
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            "kick", "part", "quit", "nick", "nick", "selfjoin", "join", "mode"
        ]
    );
}

#[test]
fn user_no_longer_seen_gets_no_nick_line_and_reappears_under_new_nick() {
    // bob parts #c (my only common channel with him) and swaps nicks with carol; bob is in #new, which I join.
    let shown = view(
        &[(ME, "me"), (BOB, "bob"), (CAROL, "carol")],
        vec![chan("#c", &[(ME, PLAIN), (BOB, PLAIN), (CAROL, PLAIN)])],
    );
    let target = view(
        &[(ME, "me"), (BOB, "carol"), (CAROL, "bob")],
        vec![
            chan("#c", &[(ME, PLAIN), (CAROL, PLAIN)]),
            chan("#new", &[(ME, PLAIN), (BOB, PLAIN)]),
        ],
    );
    let lines = plain(&shown, &target);
    assert_eq!(
        lines[..2],
        [
            ClientLine::Part {
                who: pfx("bob", "bob"),
                channel: "#c".into(),
                reason: String::new(),
                at_ms: NOW,
            },
            // No collision: bob is no longer shown, so carol takes "bob" directly; bob gets no NICK line.
            ClientLine::Nick {
                who: pfx("carol", "carol"),
                new_nick: "bob".into(),
                at_ms: NOW,
            },
        ]
    );
    assert!(matches!(&lines[2], ClientLine::SelfJoin { members, .. }
        if statuses(members) == vec![(PLAIN, "me".to_string()), (PLAIN, "carol".to_string())]));
    assert_eq!(lines.len(), 3);
}

#[test]
fn self_kick_before_own_rename_uses_old_nick() {
    let shown = view(&[(ME, "me")], vec![chan("#d", &[(ME, PLAIN)])]);
    let target = view(&[(ME, "Guest-1")], vec![]);
    let lines = plain(&shown, &target);
    assert!(matches!(&lines[0], ClientLine::Kick { target, .. } if target == "me"));
    assert!(matches!(&lines[1], ClientLine::Nick { new_nick, .. } if new_nick == "Guest-1"));
}

/// (old nick, new nick) of every line, which must all be `Nick`.
fn nick_pairs(lines: Vec<ClientLine>) -> Vec<(String, String)> {
    lines
        .into_iter()
        .map(|l| match l {
            ClientLine::Nick {
                who: Prefix::User { nick, .. },
                new_nick,
                ..
            } => (nick, new_nick),
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
    p.iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

#[test]
fn own_rename_waits_for_the_holder_of_the_new_nick() {
    // me -> bob while bob -> Guest-1 in the same batch: bob must rename first.
    let c = |ids: &[SessionId]| chan("#c", &ids.iter().map(|i| (*i, PLAIN)).collect::<Vec<_>>());
    let shown = view(&[(ME, "Guest-0"), (BOB, "bob")], vec![c(&[ME, BOB])]);
    let target = view(&[(ME, "bob"), (BOB, "Guest-1")], vec![c(&[ME, BOB])]);
    assert_eq!(
        nick_pairs(plain(&shown, &target)),
        pairs(&[("bob", "Guest-1"), ("Guest-0", "bob")])
    );
}

#[test]
fn other_user_waits_for_the_clients_old_nick() {
    // bob -> ME while me -> zed (case folding counts): the client renames first.
    let c = |ids: &[SessionId]| chan("#c", &ids.iter().map(|i| (*i, PLAIN)).collect::<Vec<_>>());
    let shown = view(&[(ME, "me"), (BOB, "bob")], vec![c(&[ME, BOB])]);
    let target = view(&[(ME, "zed"), (BOB, "ME")], vec![c(&[ME, BOB])]);
    assert_eq!(
        nick_pairs(plain(&shown, &target)),
        pairs(&[("me", "zed"), ("bob", "ME")])
    );
}

#[test]
fn own_nick_swap_quits_and_rejoins_the_other_user() {
    // me <-> bob in #c (bob op) and #d: bob quits under his old nick, me renames, bob rejoins both as "me" with +o.
    let shown = view(
        &[(ME, "me"), (BOB, "bob")],
        vec![
            chan("#c", &[(ME, PLAIN), (BOB, OP)]),
            chan("#d", &[(ME, PLAIN), (BOB, PLAIN)]),
        ],
    );
    let mut target = view(
        &[(ME, "bob"), (BOB, "me")],
        vec![
            chan("#c", &[(ME, PLAIN), (BOB, OP)]),
            chan("#d", &[(ME, PLAIN), (BOB, PLAIN)]),
        ],
    );
    // A rename keeps ident and host.
    let bob_user = ShownUser {
        nick: "me".into(),
        ..su("bob")
    };
    target.users.insert(BOB, bob_user.clone());
    target.users.insert(
        ME,
        ShownUser {
            nick: "bob".into(),
            ..su("me")
        },
    );
    let bob_new = Prefix::user(&bob_user);
    assert_eq!(
        plain(&shown, &target),
        vec![
            ClientLine::Quit {
                who: pfx("bob", "bob"),
                reason: MERGE_REASON.into(),
                at_ms: NOW,
            },
            ClientLine::Nick {
                who: pfx("me", "me"),
                new_nick: "bob".into(),
                at_ms: NOW,
            },
            ClientLine::Join {
                who: bob_new.clone(),
                channel: "#c".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
            ClientLine::Mode {
                by: Prefix::Server,
                channel: "#c".into(),
                changes: vec![ShownModeChange::Op {
                    nick: "me".into(),
                    on: true,
                }],
                at_ms: NOW,
            },
            ClientLine::Join {
                who: bob_new,
                channel: "#d".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
        ]
    );
}

#[test]
fn own_nick_in_three_cycle_breaks_it_through_other_users() {
    // me -> bob -> carol -> me. Mine (onto bob) and carol's (onto "me") must wait; bob -> carol is the other-users
    // fallback (bob and carol briefly share "carol"), which frees "bob" for me, then "me" for carol. No quit needed.
    let c = |ids: &[SessionId]| chan("#c", &ids.iter().map(|i| (*i, PLAIN)).collect::<Vec<_>>());
    let shown = view(
        &[(ME, "me"), (BOB, "bob"), (CAROL, "carol")],
        vec![c(&[ME, BOB, CAROL])],
    );
    let target = view(
        &[(ME, "bob"), (BOB, "carol"), (CAROL, "me")],
        vec![c(&[ME, BOB, CAROL])],
    );
    assert_eq!(
        nick_pairs(plain(&shown, &target)),
        pairs(&[("bob", "carol"), ("me", "bob"), ("carol", "me")])
    );
}

#[test]
fn own_swap_and_others_swap_in_one_batch() {
    // carol <-> dave among others and me <-> bob: the others' swap takes the `SessionId` fallback (never touching
    // "me"); the own swap is left with no safe rename, so bob quits and rejoins as "me".
    let c = |ids: &[SessionId]| chan("#c", &ids.iter().map(|i| (*i, PLAIN)).collect::<Vec<_>>());
    let shown = view(
        &[(ME, "me"), (BOB, "bob"), (CAROL, "carol"), (DAVE, "dave")],
        vec![c(&[ME, BOB, CAROL, DAVE])],
    );
    let target = view(
        &[(ME, "bob"), (BOB, "me"), (CAROL, "dave"), (DAVE, "carol")],
        vec![c(&[ME, BOB, CAROL, DAVE])],
    );
    let kinds: Vec<String> = plain(&shown, &target)
        .iter()
        .map(|l| match l {
            ClientLine::Nick {
                who: Prefix::User { nick, .. },
                new_nick,
                ..
            } => format!("nick {nick} {new_nick}"),
            ClientLine::Quit {
                who: Prefix::User { nick, .. },
                ..
            } => format!("quit {nick}"),
            ClientLine::Join {
                who: Prefix::User { nick, .. },
                ..
            } => format!("join {nick}"),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            "nick carol dave",
            "nick dave carol",
            "quit bob",
            "nick me bob",
            "join me",
        ]
    );
}

#[test]
fn hints_from_events_last_wins_and_folds_channels() {
    let hints = Hints::from_events(&[
        event(
            1,
            Payload::ChannelMode {
                session: BOB,
                channel: "#A".into(),
                changes: vec![],
            },
        ),
        event(
            2,
            Payload::ChannelMode {
                session: CAROL,
                channel: "#a".into(),
                changes: vec![],
            },
        ),
        event(
            3,
            Payload::ChannelTopic {
                session: BOB,
                channel: "#[x]".into(),
                text: "t".into(),
            },
        ),
        event(
            4,
            Payload::ChannelKick {
                session: BOB,
                channel: "#K".into(),
                target: CAROL,
                reason: "r".into(),
            },
        ),
        event(
            5,
            Payload::ChannelPart {
                session: DAVE,
                channel: "#P".into(),
                reason: "p".into(),
            },
        ),
        event(
            6,
            Payload::UserQuit {
                session: DAVE,
                reason: "q".into(),
            },
        ),
        event(
            7,
            Payload::NickChange {
                session: DAVE,
                nick: "x".into(),
            },
        ),
    ]);
    // Mode events are all kept, in event order.
    let mode = |by, at_ms| ModeHint {
        actor: ActorHint { by, at_ms },
        made: ModeMade::Changes(vec![]),
        oper: false,
    };
    assert_eq!(
        hints.modes,
        BTreeMap::from([("#a".to_string(), vec![mode(BOB, 1), mode(CAROL, 2)])])
    );
    assert_eq!(
        hints.topic_actor,
        BTreeMap::from([("#{x}".to_string(), ActorHint { by: BOB, at_ms: 3 })])
    );
    assert_eq!(
        hints.kicks,
        BTreeMap::from([(
            ("#k".to_string(), CAROL),
            KickHint {
                by: Some(BOB),
                reason: "r".into(),
                at_ms: 4
            }
        )])
    );
    assert_eq!(
        hints.parts,
        BTreeMap::from([(
            ("#p".to_string(), DAVE),
            ReasonHint {
                reason: "p".into(),
                at_ms: 5
            }
        )])
    );
    assert_eq!(
        hints.quits,
        BTreeMap::from([(
            DAVE,
            ReasonHint {
                reason: "q".into(),
                at_ms: 6
            }
        )])
    );
}

// ---- splits and merges ----

/// `run` with `visible` and the split naming.
fn run_split(
    shown: &ShownView,
    target: &ShownView,
    state: &State,
    hints: &Hints,
    split: Netsplit,
) -> Vec<ClientLine> {
    let visible = BTreeSet::from([ServerId(1)]);
    diff(
        shown,
        target,
        &DiffCtx {
            state,
            visible: &visible,
            hints,
            now_ms: NOW,
            split,
        },
    )
}

/// `view` with each user's server set.
fn view_on(users: &[(SessionId, &str, u32)], channels: Vec<ShownChannel>) -> ShownView {
    let mut v = view(
        &users.iter().map(|(id, n, _)| (*id, *n)).collect::<Vec<_>>(),
        channels,
    );
    for (id, _, server) in users {
        if let Some(u) = v.users.get_mut(id) {
            u.server = Some(ServerId(*server));
        }
    }
    v
}

#[test]
fn a_user_removed_by_a_partition_before_the_client_was_told_quits_with_the_split_reason() {
    // Bob (server 2) was shown; the Partition removed him from the state in the same deferred flush that hid server 2.
    let shown = view_on(
        &[(ME, "me", 1), (BOB, "bob", 2), (CAROL, "carol", 1)],
        vec![chan("#c", &[(ME, OP), (BOB, PLAIN), (CAROL, PLAIN)])],
    );
    let target = view_on(
        &[(ME, "me", 1), (CAROL, "carol", 1)],
        vec![chan("#c", &[(ME, OP), (CAROL, PLAIN)])],
    );
    let quit = |reason: &str| {
        vec![ClientLine::Quit {
            who: pfx("bob", "bob"),
            reason: reason.to_string(),
            at_ms: NOW,
        }]
    };
    let state = State::new();
    let hints = Hints::default();
    assert_eq!(
        run_split(&shown, &target, &state, &hints, Netsplit::Hidden),
        quit(SPLIT_REASON)
    );
    // HIS_NETSPLIT off: this server and the user's.
    let names = BTreeMap::from([
        (ServerId(1), "hub1.test".to_string()),
        (ServerId(2), "hub2.test".to_string()),
    ]);
    let named = Netsplit::Named {
        local: "hub1.test",
        names: &names,
    };
    assert_eq!(
        run_split(&shown, &target, &state, &hints, named),
        quit("hub1.test hub2.test")
    );
    // A server without a name falls back to the hidden reason.
    let only_local = BTreeMap::from([(ServerId(1), "hub1.test".to_string())]);
    let named = Netsplit::Named {
        local: "hub1.test",
        names: &only_local,
    };
    assert_eq!(
        run_split(&shown, &target, &state, &hints, named),
        quit(SPLIT_REASON)
    );
    // Still in the state on an invisible server (the window before the Partition): the same reason, named.
    let mut state = State::new();
    state.users.insert(BOB, state_user("bob", 2));
    let named = Netsplit::Named {
        local: "hub1.test",
        names: &names,
    };
    assert_eq!(
        run_split(&shown, &target, &state, &hints, named),
        quit("hub1.test hub2.test")
    );
    // Gone from the state while its server is visible: not a split.
    let shown_local = view_on(
        &[(ME, "me", 1), (BOB, "bob", 1)],
        vec![chan("#c", &[(ME, OP), (BOB, PLAIN)])],
    );
    let target_local = view_on(&[(ME, "me", 1)], vec![chan("#c", &[(ME, OP)])]);
    assert_eq!(
        run_split(
            &shown_local,
            &target_local,
            &State::new(),
            &hints,
            Netsplit::Hidden
        ),
        vec![ClientLine::Quit {
            who: pfx("bob", "bob"),
            reason: MERGE_REASON.to_string(),
            at_ms: NOW,
        }]
    );
}

/// A Hydra user a `Partition` removed although its server (this one) is visible: its clients see IRCu's split
/// `QUIT`, naming the lowest server the Partition left out when `HIS_NETSPLIT` is off. (The quorum rule removed a
/// primary's session on its own side; since the final rule that side always keeps it, so this rendering
/// is a safety net.)
#[test]
fn a_hydra_user_the_partition_removed_on_a_visible_server_quits_with_the_split_reason() {
    let shown = view_on(
        &[(ME, "me", 1), (BOB, "bob", 1)],
        vec![chan("#c", &[(ME, OP), (BOB, PLAIN)])],
    );
    let target = view_on(&[(ME, "me", 1)], vec![chan("#c", &[(ME, OP)])]);
    let quit = |reason: &str| {
        vec![ClientLine::Quit {
            who: pfx("bob", "bob"),
            reason: reason.to_string(),
            at_ms: NOW,
        }]
    };
    let hints = Hints::from_events(&[event(
        900,
        Payload::Partition {
            side: BTreeSet::from([ServerId(1)]),
            cut: BTreeMap::new(),
        },
    )]);
    let mut state = State::new();
    state.absent_since.insert(ServerId(3), stamp(900));
    state.absent_since.insert(ServerId(2), stamp(900));
    assert_eq!(
        run_split(&shown, &target, &state, &hints, Netsplit::Hidden),
        quit(SPLIT_REASON)
    );
    let names = BTreeMap::from([
        (ServerId(1), "leaf1.test".to_string()),
        (ServerId(2), "hub1.test".to_string()),
    ]);
    let named = Netsplit::Named {
        local: "leaf1.test",
        names: &names,
    };
    assert_eq!(
        run_split(&shown, &target, &state, &hints, named),
        quit("leaf1.test hub1.test")
    );
    // A quit hint still wins.
    let mut hinted = hints.clone();
    hinted.quits.insert(
        BOB,
        ReasonHint {
            reason: "bye".into(),
            at_ms: 950,
        },
    );
    assert_eq!(
        run_split(&shown, &target, &state, &hinted, Netsplit::Hidden),
        vec![ClientLine::Quit {
            who: pfx("bob", "bob"),
            reason: "bye".to_string(),
            at_ms: 950,
        }]
    );
}

#[test]
fn a_split_quit_shown_once_is_not_repeated_by_the_partition() {
    // The visibility window already took Bob out of the shown view; the Partition removing him changes nothing.
    let after_window = view_on(&[(ME, "me", 1)], vec![chan("#c", &[(ME, OP)])]);
    assert!(
        run_split(
            &after_window,
            &after_window.clone(),
            &State::new(),
            &Hints::default(),
            Netsplit::Hidden
        )
        .is_empty()
    );
}

#[test]
fn a_recreated_channel_is_joined_with_op() {
    let shown = view(&[(ME, "me")], vec![]);
    let mut c = chan("#c", &[(ME, OP)]);
    c.modes = ChannelModes::default();
    let target = view(&[(ME, "me")], vec![c]);
    let lines = plain(&shown, &target);
    let [ClientLine::SelfJoin { members, .. }] = &lines[..] else {
        panic!("one self join expected: {lines:?}");
    };
    assert_eq!(statuses(members), vec![(OP, "me".to_string())]);
}

#[test]
fn netjoin_of_the_winning_side_joins_its_members_then_the_server_ops_them() {
    // Equal TS (a pre-split channel): Bob and Carol come back, Bob with op, Carol with voice.
    let shown = view(&[(ME, "me")], vec![chan("#c", &[(ME, OP)])]);
    let target = view(
        &[(ME, "me"), (BOB, "bob"), (CAROL, "carol")],
        vec![chan("#c", &[(ME, OP), (BOB, OP), (CAROL, VOICE)])],
    );
    assert_eq!(
        plain(&shown, &target),
        vec![
            ClientLine::Join {
                who: pfx("bob", "bob"),
                channel: "#c".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
            ClientLine::Join {
                who: pfx("carol", "carol"),
                channel: "#c".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
            ClientLine::Mode {
                by: Prefix::Server,
                channel: "#c".into(),
                changes: vec![
                    ShownModeChange::Op {
                        nick: "bob".into(),
                        on: true
                    },
                    ShownModeChange::Voice {
                        nick: "carol".into(),
                        on: true
                    },
                ],
                at_ms: NOW,
            },
        ]
    );
}

#[test]
fn the_losing_newer_instance_is_wiped_then_joined_and_opped_as_irc_u_bursts() {
    // Our #c was recreated during the split (TS 50): me op, +ik, a limit, a ban, a topic. The other side's (TS 10)
    // wins: its members join, its op is opped, its modes and topic replace ours (ircu2 `m_burst.c` 337-360).
    let mut ours = chan("#c", &[(ME, OP)]);
    ours.created = stamp(50);
    ours.modes = ChannelModes {
        invite_only: true,
        key: Some("ours".into()),
        limit: Some(5),
        ..ChannelModes::default()
    };
    ours.bans = BTreeSet::from(["*!*@ours".to_string()]);
    ours.topic = Some(Topic {
        text: "split-era topic".into(),
        set_by: "me".into(),
        set_at: stamp(60),
    });
    let mut theirs = chan("#c", &[(ME, PLAIN), (BOB, OP)]);
    theirs.created = stamp(10);
    theirs.topic = Some(Topic {
        text: "the real topic".into(),
        set_by: "bob".into(),
        set_at: stamp(20),
    });
    let shown = view(&[(ME, "me")], vec![ours]);
    let target = view(&[(ME, "me"), (BOB, "bob")], vec![theirs]);
    use ShownModeChange as C;
    assert_eq!(
        plain(&shown, &target),
        vec![
            ClientLine::Topic {
                by: Prefix::Server,
                channel: "#c".into(),
                text: String::new(),
                at_ms: NOW,
            },
            ClientLine::Join {
                who: pfx("bob", "bob"),
                channel: "#c".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
            ClientLine::Mode {
                by: Prefix::Server,
                channel: "#c".into(),
                // ircu2's burst order: modes, the key and limit, then the members, then the bans.
                changes: vec![
                    C::Flag {
                        flag: ChanFlag::InviteOnly,
                        on: false
                    },
                    C::Key {
                        key: "ours".into(),
                        on: false
                    },
                    C::Limit(None),
                    C::Op {
                        nick: "me".into(),
                        on: false
                    },
                    C::Ban {
                        mask: "*!*@ours".into(),
                        on: false
                    },
                    C::Flag {
                        flag: ChanFlag::NoExternal,
                        on: true
                    },
                    C::Flag {
                        flag: ChanFlag::TopicOps,
                        on: true
                    },
                    C::Op {
                        nick: "bob".into(),
                        on: true
                    },
                ],
                at_ms: NOW,
            },
            ClientLine::Topic {
                by: Prefix::Server,
                channel: "#c".into(),
                text: "the real topic".into(),
                at_ms: NOW,
            },
        ]
    );
}

#[test]
fn a_losing_instance_without_a_winning_topic_only_clears() {
    let mut ours = chan("#c", &[(ME, OP)]);
    ours.created = stamp(50);
    ours.topic = Some(Topic {
        text: "split-era topic".into(),
        set_by: "me".into(),
        set_at: stamp(60),
    });
    let mut theirs = chan("#c", &[(ME, PLAIN)]);
    theirs.created = stamp(10);
    let lines = plain(
        &view(&[(ME, "me")], vec![ours]),
        &view(&[(ME, "me")], vec![theirs]),
    );
    let topics: Vec<&ClientLine> = lines
        .iter()
        .filter(|l| matches!(l, ClientLine::Topic { .. }))
        .collect();
    assert_eq!(
        topics,
        vec![&ClientLine::Topic {
            by: Prefix::Server,
            channel: "#c".into(),
            text: String::new(),
            at_ms: NOW,
        }]
    );
    assert!(matches!(lines[0], ClientLine::Topic { .. }), "{lines:?}");
}

/// Our #c (created at 100.7 s) and the merged one (100.2 s, a newer topic) are of the same second. On rules 1 ours
/// lost to an older stamp and its topic is cleared first; on rules 2 the merge was an equal-TS burst
/// (`rules::CHANNEL_TS_SECONDS_RULES`) and the topic only changes, as ircu2 shows a burst's `TOPIC`.
#[test]
fn a_same_second_instance_loses_its_topic_only_on_rules_1() {
    let mut ours = chan("#c", &[(ME, OP)]);
    ours.created = stamp(100_700);
    ours.topic = Some(Topic {
        text: "split-era topic".into(),
        set_by: "me".into(),
        set_at: stamp(100_800),
    });
    let mut theirs = chan("#c", &[(ME, OP)]);
    theirs.created = stamp(100_200);
    theirs.topic = Some(Topic {
        text: "newer topic".into(),
        set_by: "bob".into(),
        set_at: stamp(100_900),
    });
    let topic = |text: &str| ClientLine::Topic {
        by: Prefix::Server,
        channel: "#c".into(),
        text: text.into(),
        at_ms: NOW,
    };
    for (rules, expected) in [
        (1, vec![topic(""), topic("newer topic")]),
        (2, vec![topic("newer topic")]),
    ] {
        let mut state = State::new();
        state.rules_version = rules;
        let lines = run(
            &view(&[(ME, "me")], vec![ours.clone()]),
            &view(&[(ME, "me")], vec![theirs.clone()]),
            &state,
            &Hints::default(),
        );
        let topics: Vec<ClientLine> = lines
            .into_iter()
            .filter(|l| matches!(l, ClientLine::Topic { .. }))
            .collect();
        assert_eq!(topics, expected, "rules {rules}");
    }
}

/// A merge outcome: `kills` and `net_riders`.
fn outcome(kills: &[(SessionId, KillReason)], riders: &[(&str, SessionId)]) -> MergeOutcome {
    MergeOutcome {
        state: State::new(),
        kills: kills.iter().cloned().collect(),
        net_riders: riders.iter().map(|(c, s)| (c.to_string(), *s)).collect(),
        hydra_merge_conflict: 0,
        glined: Default::default(),
        soft_gone: Default::default(),
    }
}

#[test]
fn merge_hints_carry_kill_reasons_and_net_rider_kicks() {
    let mut hints = Hints::default();
    hints.add_merge(
        &outcome(
            &[
                (BOB, KillReason::OverruledByOlderNick),
                (CAROL, KillReason::SameUserHost),
            ],
            &[("#c", DAVE)],
        ),
        77,
        "*.testnet",
    );
    assert_eq!(
        hints.kills,
        BTreeMap::from([
            (
                BOB,
                "Killed (*.testnet (overruled by older nick))".to_string()
            ),
            (
                CAROL,
                "Killed (*.testnet (nick collision from same user@host))".to_string()
            ),
        ])
    );
    assert_eq!(
        hints.quits[&BOB],
        ReasonHint {
            reason: "Killed (*.testnet (overruled by older nick))".into(),
            at_ms: 77
        }
    );
    assert_eq!(
        hints.kicks[&("#c".to_string(), DAVE)],
        KickHint {
            by: None,
            reason: NET_RIDER_REASON.into(),
            at_ms: 77
        }
    );
}

#[test]
fn net_riders_are_kicked_by_the_server_and_collision_losers_quit_killed() {
    // Our #c (TS 50) lost to a +i instance (TS 10): Dave (ours) is a Net Rider; Bob lost a nick collision.
    let mut ours = chan("#c", &[(ME, OP), (BOB, PLAIN), (DAVE, PLAIN)]);
    ours.created = stamp(50);
    let mut theirs = chan("#c", &[(ME, PLAIN), (CAROL, OP)]);
    theirs.created = stamp(10);
    theirs.modes.invite_only = true;
    let shown = view(&[(ME, "me"), (BOB, "bob"), (DAVE, "dave")], vec![ours]);
    let target = view(&[(ME, "me"), (CAROL, "carol")], vec![theirs]);
    let mut hints = Hints::default();
    hints.add_merge(
        &outcome(&[(BOB, KillReason::OverruledByOlderNick)], &[("#c", DAVE)]),
        77,
        "*.testnet",
    );
    let lines = run(&shown, &target, &State::new(), &hints);
    assert_eq!(
        &lines[..2],
        &[
            ClientLine::Kick {
                by: Prefix::Server,
                channel: "#c".into(),
                target: "dave".into(),
                reason: NET_RIDER_REASON.into(),
                at_ms: 77,
            },
            ClientLine::Quit {
                who: pfx("bob", "bob"),
                reason: "Killed (*.testnet (overruled by older nick))".into(),
                at_ms: 77,
            },
        ]
    );
    assert!(matches!(&lines[2], ClientLine::Join { channel, .. } if channel == "#c"));
    // The client itself a Net Rider: the server kicks it out of the channel.
    let mut ours = chan("#c", &[(ME, OP)]);
    ours.created = stamp(50);
    let mut hints = Hints::default();
    hints.add_merge(&outcome(&[], &[("#c", ME)]), 77, "*.testnet");
    assert_eq!(
        run(
            &view(&[(ME, "me")], vec![ours]),
            &view(&[(ME, "me")], vec![]),
            &State::new(),
            &hints
        ),
        vec![ClientLine::Kick {
            by: Prefix::Server,
            channel: "#c".into(),
            target: "me".into(),
            reason: NET_RIDER_REASON.into(),
            at_ms: 77,
        }]
    );
}

/// A member gone from a channel a `BURST` reached (a service's burst join, a P10 `B`) without another hint, and still
/// a user, was kicked as a Net Rider: the server's `KICK` (ircu2 `m_burst.c` 316-317), for the client itself too. A
/// member that quit is left to the quit.
#[test]
fn burst_riders_are_kicked_by_the_server() {
    let modes = ChannelModes {
        invite_only: true,
        ..ChannelModes::default()
    };
    let burst_join = Payload::ServiceAct {
        act: ServiceAct::BurstJoin {
            channel: "#C".into(),
            ts: Some(10),
            modes: modes.clone(),
            op: true,
            voice: false,
        },
        by: Some(CAROL),
    };
    let p10_burst = Payload::P10Ops {
        ops: vec![P10Op::Burst {
            channel: "#C".into(),
            ts: 10,
            modes,
            members: vec![],
            bans: vec![],
        }],
    };
    for payload in [burst_join, p10_burst] {
        let hints = Hints::from_events(&[event(77, payload.clone())]);
        let shown = view(
            &[(ME, "me"), (BOB, "bob"), (DAVE, "dave")],
            vec![chan("#c", &[(ME, PLAIN), (BOB, PLAIN), (DAVE, PLAIN)])],
        );
        let target = view(
            &[(ME, "me"), (BOB, "bob")],
            vec![chan("#c", &[(ME, PLAIN)])],
        );
        let lines = run(&shown, &target, &State::new(), &hints);
        assert_eq!(
            lines,
            vec![
                ClientLine::Kick {
                    by: Prefix::Server,
                    channel: "#c".into(),
                    target: "bob".into(),
                    reason: NET_RIDER_REASON.into(),
                    at_ms: 77,
                },
                ClientLine::Quit {
                    who: pfx("dave", "dave"),
                    reason: MERGE_REASON.into(),
                    at_ms: NOW,
                },
            ],
            "{payload:?}"
        );
        let lines = run(
            &view(&[(ME, "me")], vec![chan("#c", &[(ME, PLAIN)])]),
            &view(&[(ME, "me")], vec![]),
            &State::new(),
            &hints,
        );
        assert_eq!(
            lines,
            vec![ClientLine::Kick {
                by: Prefix::Server,
                channel: "#c".into(),
                target: "me".into(),
                reason: NET_RIDER_REASON.into(),
                at_ms: 77,
            }],
            "{payload:?}"
        );
    }
}

#[test]
fn a_three_way_equal_ts_merge_shows_the_union_of_members_and_modes() {
    // Three sides of a pre-split channel (equal TS): ours kept +n; one side set +m and opped Bob there; another added
    // a ban and Carol. The merged instance is the union; nothing is wiped.
    let shown = view(&[(ME, "me")], vec![chan("#c", &[(ME, OP)])]);
    let mut merged = chan("#c", &[(ME, OP), (BOB, OP), (CAROL, PLAIN)]);
    merged.modes.moderated = true;
    merged.bans = BTreeSet::from(["*!*@spam".to_string()]);
    let target = view(&[(ME, "me"), (BOB, "bob"), (CAROL, "carol")], vec![merged]);
    use ShownModeChange as C;
    assert_eq!(
        plain(&shown, &target),
        vec![
            ClientLine::Join {
                who: pfx("bob", "bob"),
                channel: "#c".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
            ClientLine::Join {
                who: pfx("carol", "carol"),
                channel: "#c".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
            ClientLine::Mode {
                by: Prefix::Server,
                channel: "#c".into(),
                changes: vec![
                    C::Flag {
                        flag: ChanFlag::Moderated,
                        on: true
                    },
                    C::Op {
                        nick: "bob".into(),
                        on: true
                    },
                    C::Ban {
                        mask: "*!*@spam".into(),
                        on: true
                    },
                ],
                at_ms: NOW,
            },
        ]
    );
}

// ---- delayed joins, host changes, account and away, KILL and G-line quits ----

#[test]
fn reveal_of_a_delayed_member_is_its_join() {
    // A delayed member is not in the projection; its reveal adds it: a Join (with its away state).
    let shown = view(&[(ME, "me")], vec![chan("#c", &[(ME, PLAIN)])]);
    let mut target = view(
        &[(ME, "me"), (BOB, "bob")],
        vec![chan("#c", &[(ME, PLAIN), (BOB, PLAIN)])],
    );
    target.users.get_mut(&BOB).expect("bob").away = Some("afk".into());
    assert_eq!(
        plain(&shown, &target),
        vec![ClientLine::Join {
            who: pfx("bob", "bob"),
            channel: "#c".into(),
            account: None,
            realname: String::new(),
            away: Some("afk".into()),
            at_ms: NOW,
        }]
    );
}

#[test]
fn own_reveal_is_a_join_of_its_own() {
    let delayed = Membership {
        delayed: true,
        ..PLAIN
    };
    let shown = view(&[(ME, "me")], vec![chan("#c", &[(ME, delayed)])]);
    let target = view(&[(ME, "me")], vec![chan("#c", &[(ME, PLAIN)])]);
    assert_eq!(
        plain(&shown, &target),
        vec![ClientLine::Join {
            who: pfx("me", "me"),
            channel: "#c".into(),
            account: None,
            realname: String::new(),
            away: None,
            at_ms: NOW,
        }]
    );
}

#[test]
fn derived_modes_come_and_go_with_minus_before_plus() {
    let mut old = chan("#c", &[(ME, PLAIN)]);
    old.modes.tls_only = true;
    let mut new = old.clone();
    new.tls_insecure = true;
    new.was_deljoins = true;
    let shown = view(&[(ME, "me")], vec![old]);
    let target = view(&[(ME, "me")], vec![new]);
    assert_eq!(
        plain(&shown, &target),
        vec![ClientLine::Mode {
            by: Prefix::Server,
            channel: "#c".into(),
            changes: vec![
                ShownModeChange::Flag {
                    flag: ChanFlag::TlsOnly,
                    on: false
                },
                ShownModeChange::Derived {
                    mode: DerivedMode::WasDelJoins,
                    on: true
                },
                ShownModeChange::Derived {
                    mode: DerivedMode::TlsInsecure,
                    on: true
                },
            ],
            at_ms: NOW,
        }]
    );
    // And back: -z before +Z.
    assert_eq!(
        plain(&target, &shown),
        vec![ClientLine::Mode {
            by: Prefix::Server,
            channel: "#c".into(),
            changes: vec![
                ShownModeChange::Derived {
                    mode: DerivedMode::TlsInsecure,
                    on: false
                },
                ShownModeChange::Derived {
                    mode: DerivedMode::WasDelJoins,
                    on: false
                },
                ShownModeChange::Flag {
                    flag: ChanFlag::TlsOnly,
                    on: true
                },
            ],
            at_ms: NOW,
        }]
    );
}

#[test]
fn account_login_with_hidden_host_is_account_then_host_change() {
    let shown = view(
        &[(ME, "me"), (BOB, "bob")],
        vec![
            chan("#c", &[(ME, PLAIN), (BOB, OP)]),
            chan("#d", &[(ME, PLAIN), (BOB, PLAIN)]),
        ],
    );
    let mut target = shown.clone();
    {
        let bob = target.users.get_mut(&BOB).expect("bob");
        bob.account = Some("acct".into());
        bob.host = "acct.users.test".into();
    }
    let lines = plain(&shown, &target);
    assert_eq!(
        lines,
        vec![
            ClientLine::Account {
                who: pfx("bob", "bob"),
                account: Some("acct".into()),
                at_ms: NOW,
            },
            ClientLine::HostChange {
                who: Prefix::User {
                    nick: "bob".into(),
                    ident: "~bob".into(),
                    host: "bob.host".into(),
                    account: Some("acct".into()),
                },
                ident: "~bob".into(),
                host: "acct.users.test".into(),
                me: false,
                rejoin: vec![
                    Rejoin {
                        channel: "#c".into(),
                        status: OP,
                    },
                    Rejoin {
                        channel: "#d".into(),
                        status: PLAIN,
                    },
                ],
                account: Some("acct".into()),
                realname: String::new(),
                away: None,
                at_ms: NOW,
            },
        ]
    );
}

#[test]
fn away_changes_of_others_are_lines_but_not_the_clients_own() {
    let shown = view(
        &[(ME, "me"), (BOB, "bob")],
        vec![chan("#c", &[(ME, PLAIN), (BOB, PLAIN)])],
    );
    let mut target = shown.clone();
    target.users.get_mut(&BOB).expect("bob").away = Some("gone".into());
    target.users.get_mut(&ME).expect("me").away = Some("me too".into());
    assert_eq!(
        plain(&shown, &target),
        vec![ClientLine::Away {
            who: pfx("bob", "bob"),
            message: Some("gone".into()),
            at_ms: NOW,
        }]
    );
}

#[test]
fn own_host_change_rejoins_only_revealed_channels() {
    let delayed = Membership {
        delayed: true,
        ..PLAIN
    };
    let shown = view(
        &[(ME, "me")],
        vec![chan("#c", &[(ME, OP)]), chan("#d", &[(ME, delayed)])],
    );
    let mut target = shown.clone();
    target.users.get_mut(&ME).expect("me").host = "x.users.test".into();
    let lines = plain(&shown, &target);
    let [ClientLine::HostChange { me, rejoin, .. }] = &lines[..] else {
        panic!("one host change: {lines:?}");
    };
    assert!(*me);
    assert_eq!(
        rejoin,
        &vec![Rejoin {
            channel: "#c".into(),
            status: OP,
        }]
    );
}

#[test]
fn user_kill_and_gline_quit_texts() {
    let shown = view(
        &[(ME, "me"), (BOB, "bob"), (CAROL, "carol")],
        vec![chan("#c", &[(ME, PLAIN), (BOB, PLAIN), (CAROL, PLAIN)])],
    );
    let target = view(&[(ME, "me")], vec![chan("#c", &[(ME, PLAIN)])]);
    let mut state = State::new();
    state.glines.insert(
        "*@carol.host".into(),
        ircu3_core::rules::make_gline("*@carol.host", "spam", u64::MAX, 0, true, "oper", stamp(9))
            .expect("gline"),
    );
    let events = vec![
        event(
            7,
            Payload::UserKill {
                session: DAVE,
                target: BOB,
                reason: "flooding".into(),
            },
        ),
        event(
            9,
            Payload::GlineSet {
                session: DAVE,
                mask: "*@carol.host".into(),
                reason: "spam".into(),
                expire_ms: u64::MAX,
                lifetime_ms: 0,
                active: Some(true),
            },
        ),
    ];
    let mut hints = Hints::from_events(&events);
    hints.resolve_kills(|_| "*.undernet.org".to_string());
    let lines = run(&shown, &target, &state, &hints);
    assert_eq!(
        lines,
        vec![
            ClientLine::Quit {
                who: pfx("bob", "bob"),
                reason: "Killed (*.undernet.org (flooding))".into(),
                at_ms: 7,
            },
            ClientLine::Quit {
                who: pfx("carol", "carol"),
                reason: "G-lined (spam)".into(),
                at_ms: 9,
            },
        ]
    );
}

#[test]
fn merge_glined_users_quit_with_the_glines_reason() {
    let mut outcome = MergeOutcome {
        state: State::new(),
        kills: BTreeMap::new(),
        net_riders: BTreeSet::new(),
        hydra_merge_conflict: 0,
        glined: BTreeMap::new(),
        soft_gone: BTreeSet::new(),
    };
    outcome.glined.insert(BOB, "*@bob.host".into());
    let mut hints = Hints::default();
    let reasons = BTreeMap::from([("*@bob.host".to_string(), "drones".to_string())]);
    hints.add_merge_with_glines(&outcome, 11, "*.undernet.org", &reasons);
    assert_eq!(hints.quits[&BOB].reason, "G-lined (drones)");
}
