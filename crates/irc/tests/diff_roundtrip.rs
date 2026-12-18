//! Round trip: a client that has been shown `shown` and reads the rendered `diff(shown, target)` (plus, for channels it
//! joined, the replies to `MODE #c`, `MODE #c b`, `MODE #c e` a real client asks for) knows exactly `target`, in the
//! comparison form of `ComparableView`, and every fact it knows of a user (ident, host, account, away, realname: what
//! its capabilities let it follow) agrees with `target` (`ClientModel::check_facts`). Every combination of the
//! capabilities that shape the rendering is generated.
//!
//! The client's own nick comes from the same pool as other users' nicks, so nick swaps and cycles among other users and
//! through the client's own nick are generated and must round-trip. Users' displayed hosts, accounts and away messages
//! change between the views; the client's own join may be delayed (`+D`), and the derived `+d`/`+z` come and go.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::state::{ChannelModes, Membership, State, Topic};
use ircu3_irc::caps::{Cap, CapSet};
use ircu3_irc::client_model::{ClientModel, ComparableView};
use ircu3_irc::diff::{
    ActorHint, ClientLine, DiffCtx, Hints, KickHint, ModeHint, ModeMade, NamesEntry, Netsplit,
    ReasonHint, diff,
};
use ircu3_irc::render::{RenderCtx, mode_query_replies, render, to_wire};
use ircu3_irc::view::{ShownChannel, ShownUser, ShownView};
use proptest::prelude::*;

const ME: SessionId = SessionId(1);
const OTHERS: [u128; 5] = [2, 3, 4, 5, 6];
const NICKS: [&str; 8] = [
    "alice", "Bob", "carol", "dave", "Eve", "frank", "[x]", "g^h",
];
const CHANNELS: [&str; 3] = ["#a", "#B", "#c[1]"];
const MASKS: [&str; 4] = ["*!*@a.net", "*!*@B.org", "x!*@*", "*!y@*"];
const ACCOUNTS: [&str; 2] = ["acct", "other"];
const AWAY: [&str; 2] = ["gone", "back soon"];

/// The capabilities that change what the view diff renders, but `multi-prefix`, which every combination has: without
/// it `353` shows an op's voice to nobody (IRCu), so no client could follow it.
const RENDER_CAPS: [Cap; 8] = [
    Cap::ServerTime,
    Cap::ExtendedJoin,
    Cap::AwayNotify,
    Cap::AccountNotify,
    Cap::Chghost,
    Cap::UserhostInNames,
    Cap::AccountTag,
    Cap::MessageTags,
];

fn caps_of(mask: u16) -> CapSet {
    RENDER_CAPS
        .iter()
        .enumerate()
        .filter(|(i, _)| mask & (1 << i) != 0)
        .map(|(_, c)| *c)
        .chain([Cap::MultiPrefix])
        .collect()
}

fn membership() -> impl Strategy<Value = Membership> {
    (any::<bool>(), any::<bool>()).prop_map(|(op, voice)| Membership {
        op,
        voice,
        delayed: false,
    })
}

fn mask_set() -> impl Strategy<Value = BTreeSet<String>> {
    proptest::sample::subsequence(MASKS.to_vec(), 0..=MASKS.len())
        .prop_map(|v| v.into_iter().map(str::to_string).collect())
}

/// Modes with the derived `+d` and `+z` as a projection can show them.
fn modes() -> impl Strategy<Value = (ChannelModes, bool, bool)> {
    (
        proptest::array::uniform14(any::<bool>()),
        proptest::option::of("[a-z0-9]{1,6}"),
        proptest::option::of(1u32..100),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(f, key, limit, d, z)| {
            let modes = ChannelModes {
                invite_only: f[0],
                moderated: f[1],
                no_external: f[2],
                topic_ops: f[3],
                secret: f[4],
                // `+s` and `+p` exclude each other in the state (`merge.rs`, `apply_channel.rs`).
                private: f[5] && !f[4],
                reg_only: f[6],
                del_joins: f[7],
                registered: f[8],
                no_colour: f[9],
                no_ctcp: f[10],
                no_part_msgs: f[11],
                moderate_noreg: f[12],
                tls_only: f[13],
                key,
                limit,
            };
            let (d, z) = (d && !modes.del_joins, z && modes.tls_only);
            (modes, d, z)
        })
}

/// One channel's content: me's status, other members (by index into OTHERS), modes, topic, lists.
#[derive(Debug, Clone)]
struct ChanGen {
    me: Membership,
    others: [Option<Membership>; 5],
    modes: (ChannelModes, bool, bool),
    topic: Option<String>,
    bans: BTreeSet<String>,
    excepts: BTreeSet<String>,
    upper: bool,
}

fn chan_gen() -> impl Strategy<Value = ChanGen> {
    (
        (membership(), proptest::bool::weighted(0.2)),
        proptest::array::uniform5(proptest::option::weighted(0.6, membership())),
        modes(),
        proptest::option::of("[ -~]{1,40}"),
        mask_set(),
        mask_set(),
        any::<bool>(),
    )
        .prop_map(
            |((me, delayed), others, modes, topic, bans, excepts, upper)| ChanGen {
                me: Membership {
                    // A delayed join is never opped or voiced (either reveals it).
                    delayed: delayed && !me.op && !me.voice,
                    ..me
                },
                others,
                modes,
                topic,
                bans,
                excepts,
                upper,
            },
        )
}

/// What may change of a user between views: host (two choices), account, away.
#[derive(Debug, Clone, Copy)]
struct UserGen {
    hidden: bool,
    account: Option<usize>,
    away: Option<usize>,
}

fn user_gen() -> impl Strategy<Value = UserGen> {
    (
        any::<bool>(),
        proptest::option::of(0..ACCOUNTS.len()),
        proptest::option::of(0..AWAY.len()),
    )
        .prop_map(|(hidden, account, away)| UserGen {
            hidden,
            account,
            away,
        })
}

fn view() -> impl Strategy<Value = ShownView> {
    (
        Just(NICKS.to_vec()).prop_shuffle(),
        proptest::array::uniform3(proptest::option::weighted(0.7, chan_gen())),
        proptest::array::uniform6(user_gen()),
    )
        .prop_map(|(nicks, chans, users)| build_view(&nicks, &chans, &users))
}

fn shown_user(nick: &str, i: u128, g: UserGen) -> ShownUser {
    // Ident and realname are stable per session (nothing changes them); the displayed host changes with `+x`.
    ShownUser {
        nick: nick.to_string(),
        ident: format!("~u{i}"),
        host: if g.hidden {
            format!("u{i}.users.test")
        } else {
            format!("h{i}.test")
        },
        server: None,
        account: g.account.map(|a| ACCOUNTS[a].to_string()),
        away: g.away.map(|a| AWAY[a].to_string()),
        realname: format!("Real Name {i}"),
        oper: false,
    }
}

/// `nicks` is a permutation of `NICKS`: the client takes the one after the `OTHERS`' nicks.
fn build_view(nicks: &[&str], chans: &[Option<ChanGen>; 3], gens: &[UserGen; 6]) -> ShownView {
    let mut users = BTreeMap::from([(ME, shown_user(nicks[OTHERS.len()], 1, gens[0]))]);
    let mut channels = BTreeMap::new();
    for (name, spec) in CHANNELS.iter().zip(chans) {
        let Some(g) = spec else { continue };
        let mut members = BTreeMap::from([(ME, g.me)]);
        for (i, m) in g.others.iter().enumerate() {
            if let Some(m) = m {
                let id = OTHERS[i];
                members.insert(SessionId(id), *m);
                users.insert(SessionId(id), shown_user(nicks[i], id, gens[i + 1]));
            }
        }
        let display = if g.upper {
            name.to_ascii_uppercase()
        } else {
            name.to_string()
        };
        let (modes, was_deljoins, tls_insecure) = g.modes.clone();
        channels.insert(
            casefold_rfc1459(name),
            ShownChannel {
                name: display,
                created: Stamp::ZERO,
                members,
                modes,
                topic: g.topic.as_ref().map(|t| Topic {
                    text: t.clone(),
                    set_by: "x!y@z".into(),
                    set_at: Stamp::ZERO,
                }),
                bans: g.bans.clone(),
                excepts: g.excepts.clone(),
                was_deljoins,
                tls_insecure,
            },
        );
    }
    ShownView {
        me: ME,
        users,
        channels,
    }
}

/// Random hints over the generated sessions and channels: what kind of event (if any) explains a removal.
fn hints() -> impl Strategy<Value = Hints> {
    let session = (1u128..=6).prop_map(SessionId);
    let chan = proptest::sample::select(CHANNELS.to_vec()).prop_map(casefold_rfc1459);
    (
        proptest::collection::vec((chan.clone(), session.clone()), 0..4),
        proptest::collection::vec((chan.clone(), session.clone(), session.clone()), 0..4),
        proptest::collection::vec(session.clone(), 0..3),
        proptest::collection::vec((chan, session), 0..3),
    )
        .prop_map(|(parts, kicks, quits, actors)| {
            let mut h = Hints::default();
            for (c, s) in parts {
                h.parts.insert(
                    (c, s),
                    ReasonHint {
                        reason: "part reason".into(),
                        at_ms: 1,
                    },
                );
            }
            for (c, target, by) in kicks {
                h.kicks.insert(
                    (c, target),
                    KickHint {
                        by: Some(by),
                        reason: "kick reason".into(),
                        at_ms: 2,
                    },
                );
            }
            for s in quits {
                h.quits.insert(
                    s,
                    ReasonHint {
                        reason: "quit reason".into(),
                        at_ms: 3,
                    },
                );
            }
            for (c, s) in actors {
                // An actor of every removal: the additions are the server's (two MODE lines).
                h.modes.entry(c.clone()).or_default().push(ModeHint {
                    actor: ActorHint { by: s, at_ms: 4 },
                    made: ModeMade::Removals,
                    oper: false,
                });
                h.topic_actor.insert(c, ActorHint { by: s, at_ms: 5 });
            }
            h
        })
}

/// Feed the rendered diff (and the mode query replies for joined channels) into a model with `caps` seeded with
/// `shown`; every line must apply (`ignored() == 0`).
fn replay(shown: &ShownView, target: &ShownView, hints: &Hints, caps: CapSet) -> ClientModel {
    let state = State::new();
    let visible = BTreeSet::from([ServerId(1)]);
    let ctx = DiffCtx {
        state: &state,
        visible: &visible,
        hints,
        now_ms: 1_700_000_000_000,
        split: Netsplit::Hidden,
    };
    let lines = diff(shown, target, &ctx);
    let mut model = ClientModel::from_view(shown, caps);
    for line in &lines {
        let nick = model.nick().to_string();
        let rctx = RenderCtx {
            server_name: "hub1.test",
            nick: &nick,
            caps,
            actor_server: "hub1.test",
            topic_server: "hub1.test",
        };
        let wire = to_wire(&render(line, &rctx));
        assert!(wire.dropped.is_empty(), "dropped {:?}", wire.dropped);
        assert_eq!(model.feed(&wire.bytes), 0);
        assert_eq!(model.ignored(), 0, "model ignored a line of {line:?}");
        if let ClientLine::SelfJoin { channel, .. } = line {
            let chan = &target.channels[&casefold_rfc1459(channel)];
            let nick = model.nick().to_string();
            let qctx = RenderCtx {
                nick: &nick,
                ..rctx
            };
            let wire = to_wire(&mode_query_replies(chan, &qctx, true));
            assert!(wire.dropped.is_empty());
            assert_eq!(model.feed(&wire.bytes), 0);
            assert_eq!(
                model.ignored(),
                0,
                "ignored a mode query reply for {channel}"
            );
        }
    }
    model
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn rendered_diff_takes_client_from_shown_to_target(
        shown in view(),
        target in view(),
        hints in hints(),
        caps in any::<u16>(),
    ) {
        let caps = caps_of(caps);
        let model = replay(&shown, &target, &hints, caps);
        prop_assert_eq!(model.comparable(), ComparableView::from(&target));
        let facts = model.check_facts(&target);
        prop_assert!(facts.is_ok(), "{:?} with {:?}", facts, caps);
    }

    #[test]
    fn diff_to_self_is_empty(v in view(), hints in hints()) {
        let state = State::new();
        let visible = BTreeSet::new();
        let ctx = DiffCtx {
            state: &state,
            visible: &visible,
            hints: &hints,
            now_ms: 0,
            split: Netsplit::Hidden,
        };
        prop_assert!(diff(&v, &v, &ctx).is_empty());
    }

    #[test]
    fn hostile_text_never_breaks_a_line(
        text in "[\\x00-\\x7f\\r\\n]{0,600}",
        nick_ok in any::<bool>(),
        caps in any::<u16>(),
    ) {
        let who = ircu3_irc::diff::Prefix::User {
            nick: if nick_ok { "bob".into() } else { text.clone() },
            ident: "~b".into(),
            host: "h".into(),
            account: Some(text.clone()),
        };
        let lines = vec![
            ClientLine::Topic { by: who.clone(), channel: "#c".into(), text: text.clone(), at_ms: 0 },
            ClientLine::Quit { who: who.clone(), reason: text.clone(), at_ms: 0 },
            ClientLine::Part { who: who.clone(), channel: "#c".into(), reason: text.clone(), at_ms: 0 },
            ClientLine::Kick { by: who.clone(), channel: "#c".into(), target: "me".into(), reason: text.clone(), at_ms: 0 },
            ClientLine::Away { who: who.clone(), message: Some(text.clone()), at_ms: 0 },
            ClientLine::Account { who: who.clone(), account: Some(text.clone()), at_ms: 0 },
            ClientLine::Join {
                who: who.clone(), channel: "#c".into(), account: Some(text.clone()), realname: text.clone(),
                away: Some(text.clone()), at_ms: 0,
            },
            ClientLine::SelfJoin {
                who: who.clone(), channel: "#c".into(), secret: false, private: false,
                topic: Some(Topic { text: text.clone(), set_by: text.clone(), set_at: Stamp::ZERO }),
                members: vec![
                    NamesEntry { status: Membership::default(), nick: text.clone(), ident: "~x".into(), host: "h".into() },
                    NamesEntry { status: Membership::default(), nick: "me".into(), ident: "~me".into(), host: "h".into() },
                ],
                account: Some(text.clone()),
                realname: text.clone(),
                at_ms: 0,
            },
        ];
        let ctx = RenderCtx {
            server_name: "s",
            nick: "me",
            caps: caps_of(caps),
            actor_server: "s",
            topic_server: "s",
        };
        for line in &lines {
            let rendered = render(line, &ctx);
            let wire = to_wire(&rendered);
            let text = String::from_utf8_lossy(&wire.bytes);
            let count = text.split_inclusive("\r\n").count();
            prop_assert_eq!(count + wire.dropped.len(), rendered.len());
            for l in text.split_inclusive("\r\n") {
                prop_assert_eq!(l.matches('\n').count(), 1);
                prop_assert!(!l.contains('\0'));
                // The 512-byte limit is on the body: everything after the tag section.
                let body = match l.strip_prefix('@') {
                    Some(tagged) => &tagged[tagged.find(' ').expect("tag section ends") + 1..],
                    None => l,
                };
                prop_assert!(body.len() <= 512, "{} bytes: {:?}", body.len(), body);
                prop_assert!(body.starts_with(':'));
            }
            if nick_ok {
                prop_assert!(wire.dropped.is_empty(), "dropped {:?}", wire.dropped);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Every capability combination on the same pair of views (fewer cases: each runs all 256).
    #[test]
    fn every_cap_combination_round_trips(
        shown in view(),
        target in view(),
        hints in hints(),
    ) {
        for mask in 0..(1u16 << RENDER_CAPS.len()) {
            let caps = caps_of(mask);
            let model = replay(&shown, &target, &hints, caps);
            prop_assert_eq!(model.comparable(), ComparableView::from(&target));
            let facts = model.check_facts(&target);
            prop_assert!(facts.is_ok(), "{:?} with {:?}", facts, caps);
        }
    }
}
