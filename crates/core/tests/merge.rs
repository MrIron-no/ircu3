//! Split and burst merge (split-semantics.md §2, Addendum A4): one table per §2 row, the
//! three-way cases, and properties of `Partition` and `merge::merge_sides`.
//!
//! Expected values are written out by hand from the ircu2 sources cited per test; they are never derived from the
//! code under test.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::{BlobSource, MissingBlob, apply, apply_with};
use ircu3_core::event::{Event, Payload, SideRef};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::merge::{KillReason, SideState, merge_sides, merge_sides_at};
use ircu3_core::oper::{OperGrant, OperScope};
use ircu3_core::rules;
use ircu3_core::state::{
    AccountMeta, Channel, ChannelBase, ChannelModes, ForkBase, Gline, Jupe, ListEntry, Membership,
    State, Topic, User,
};
use proptest::prelude::*;

// ---- Fixtures ----

const A1: SessionId = SessionId(0xa1);
const A2: SessionId = SessionId(0xa2);
const B1: SessionId = SessionId(0xb1);
const B2: SessionId = SessionId(0xb2);

fn o(server: u32) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

fn st(server: u32, wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

fn servers(ids: &[u32]) -> BTreeSet<ServerId> {
    ids.iter().map(|i| ServerId(*i)).collect()
}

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
const PLAIN: Membership = Membership {
    op: false,
    voice: false,
    delayed: false,
};

/// A state of the side `side`.
fn side(ids: &[u32]) -> State {
    let mut s = State::new();
    s.side = Some(servers(ids));
    s
}

/// Adds a user of server `server` whose nick was set at `nick_ts` (wall ms on that server).
fn user(
    s: &mut State,
    sid: SessionId,
    nick: &str,
    ident: &str,
    host: &str,
    server: u32,
    nick_ts: u64,
) {
    s.users.insert(
        sid,
        User {
            nick: nick.into(),
            ident: ident.into(),
            host: host.into(),
            owner: o(server),
            generation: Generation(0),
            realname: String::new(),
            account: None,
            away: None,
            channels: BTreeSet::new(),
            invisible: false,
            nick_ts: st(server, nick_ts),
            hydra: None,
            ip: String::new(),
            umodes: Default::default(),
            oper: None,
            silence: Vec::new(),
            resume: None,
            bot: false,
            account_meta: Default::default(),
            connected_ms: 0,
        },
    );
    s.nicks.insert(rules::casefold_rfc1459(nick), sid);
}

/// Adds channel `name` created at `created` with `members` (who must exist).
fn chan<'a>(
    s: &'a mut State,
    name: &str,
    created: Stamp,
    members: &[(SessionId, Membership)],
) -> &'a mut Channel {
    let key = rules::casefold_rfc1459(name);
    for (sid, _) in members {
        s.users
            .get_mut(sid)
            .expect("member exists")
            .channels
            .insert(key.clone());
    }
    s.channels.entry(key).or_insert(Channel {
        name: name.into(),
        created,
        members: members.iter().copied().collect(),
        modes: ChannelModes::default(),
        topic: None,
        bans: BTreeMap::new(),
        excepts: BTreeMap::new(),
        invites: BTreeSet::new(),
    })
}

fn ban(mask: &str, at: u64) -> (String, ListEntry) {
    (
        rules::casefold_rfc1459(mask),
        ListEntry {
            mask: mask.into(),
            set_by: "op".into(),
            set_at: st(1, at),
        },
    )
}

fn topic(text: &str, at: u64) -> Topic {
    Topic {
        text: text.into(),
        set_by: "op!o@h".into(),
        set_at: st(1, at),
    }
}

/// Records the current channels as the side's fork base (what its `Partition` would have pushed).
fn fork_here(s: &mut State) {
    s.fork_base.push(ForkBase {
        before: None,
        channels: s
            .channels
            .iter()
            .map(|(k, c)| (k.clone(), ChannelBase::of(c)))
            .collect(),
    });
}

fn merged(sides: Vec<State>) -> ircu3_core::merge::MergeOutcome {
    let blobs: Vec<SideState> = sides.into_iter().map(|state| SideState { state }).collect();
    merge_sides(&blobs)
}

fn members(s: &State, name: &str) -> Vec<(SessionId, Membership)> {
    s.channels[&rules::casefold_rfc1459(name)]
        .members
        .iter()
        .map(|(k, v)| (*k, *v))
        .collect()
}

/// Two sides of the network {1,2,3,4}: A = {1,2} with A1, A2 on server 1; B = {3,4} with B1, B2 on server 3.
fn two_sides() -> (State, State) {
    let mut a = side(&[1, 2]);
    user(&mut a, A1, "alice", "a", "a.host", 1, 10);
    user(&mut a, A2, "amy", "y", "y.host", 1, 11);
    let mut b = side(&[3, 4]);
    user(&mut b, B1, "bob", "b", "b.host", 3, 12);
    user(&mut b, B2, "bea", "e", "e.host", 3, 13);
    (a, b)
}

// ---- §2 row: split (Partition) ----

fn event(origin: u32, seq: u64, wall: u64, session: Option<SessionId>, payload: Payload) -> Event {
    Event {
        origin: o(origin),
        seq,
        stamp: st(origin, wall),
        session: session.map(|s| (s, Generation(0))),
        payload,
    }
}

fn partition(origin: u32, wall: u64, side: &[u32]) -> Event {
    event(
        origin,
        100,
        wall,
        None,
        Payload::Partition {
            side: servers(side),
            cut: BTreeMap::new(),
        },
    )
}

/// The `Netsplit` from `origin` that ends the soft split of `cut` (split-semantics.md, "Soft split").
fn netsplit(origin: u32, wall: u64, cut: &[u32]) -> Event {
    event(
        origin,
        101,
        wall,
        None,
        Payload::Netsplit {
            servers: servers(cut),
        },
    )
}

/// The whole network before a split: A1 (server 1) and B1 (server 3) share #both; B2 alone in #bonly.
fn whole() -> State {
    let mut s = State::new();
    user(&mut s, A1, "alice", "a", "a.host", 1, 10);
    user(&mut s, B1, "bob", "b", "b.host", 3, 12);
    user(&mut s, B2, "bea", "e", "e.host", 3, 13);
    chan(&mut s, "#both", st(1, 20), &[(A1, OP), (B1, OP)]);
    chan(&mut s, "#bonly", st(3, 21), &[(B2, OP)]);
    s
}

/// IRCu: far users QUIT `*.net *.split` (`s_misc.c` exit_one_client for each server lost); a channel whose last
/// member left is destroyed (`channel.c` sub1_from_channel). Here at the `Netsplit` that ends the soft split.
#[test]
fn netsplit_quits_far_users_and_deletes_emptied_channels() {
    let mut s = whole();
    apply(&mut s, &partition(1, 500, &[1, 2]));
    apply(&mut s, &netsplit(1, 501, &[3, 4]));
    assert!(s.soft_split.is_empty());
    assert_eq!(s.side, Some(servers(&[1, 2])));
    assert_eq!(s.users.keys().copied().collect::<Vec<_>>(), vec![A1]);
    assert_eq!(s.nicks.keys().cloned().collect::<Vec<_>>(), vec!["alice"]);
    assert_eq!(members(&s, "#both"), vec![(A1, OP)]);
    assert!(!s.channels.contains_key("#bonly"));
    assert_eq!(s.users[&A1].channels, BTreeSet::from(["#both".to_string()]));
    // The fork base holds both channels as they were before the split.
    assert_eq!(s.fork_base.len(), 1);
    assert_eq!(s.fork_base[0].before, None);
    assert_eq!(
        s.fork_base[0].channels["#both"].ops,
        BTreeSet::from([A1, B1])
    );
    assert!(s.fork_base[0].channels.contains_key("#bonly"));
}

#[test]
fn partition_is_ignored_when_it_does_not_shrink_the_side() {
    let mut s = whole();
    apply(&mut s, &partition(1, 500, &[1, 2]));
    let once = s.clone();
    // Same side again, a side not holding the emitter, a side that is not a subset: no-ops.
    apply(&mut s, &partition(1, 600, &[1, 2]));
    apply(&mut s, &partition(1, 601, &[2]));
    apply(&mut s, &partition(1, 602, &[1, 3]));
    assert_eq!(s, once);
    // A nested partition pushes a second base whose `before` is the side it split.
    apply(&mut s, &partition(1, 700, &[1]));
    assert_eq!(s.fork_base.len(), 2);
    assert_eq!(s.fork_base[1].before, Some(servers(&[1, 2])));
}

/// After the netsplit the far-only channel is gone, so a JOIN creates it anew with the joiner as op (IRCu
/// `m_join.c`: a new channel's creator gets op), `created` = the join's stamp.
#[test]
fn join_of_a_channel_missing_after_the_netsplit_creates_it_with_op() {
    let mut s = whole();
    apply(&mut s, &partition(1, 500, &[1, 2]));
    apply(&mut s, &netsplit(1, 501, &[3, 4]));
    apply(
        &mut s,
        &event(
            1,
            101,
            600,
            Some(A1),
            Payload::ChannelJoin {
                session: A1,
                channel: "#bonly".into(),
                key: None,
            },
        ),
    );
    let c = &s.channels["#bonly"];
    assert_eq!(c.created, st(1, 600));
    assert_eq!(members(&s, "#bonly"), vec![(A1, OP)]);
}

// ---- §2 row: merge, different TS (m_burst.c 281-360) ----

/// The older `created` wins; the newer instance loses modes, key, limit, bans and topic, its members stay without
/// op or voice (`m_burst.c` 336-360: wipeout of modes, BAN_BURST_WIPEOUT, topic cleared).
#[test]
fn different_ts_older_wins_and_newer_side_is_wiped_and_deopped() {
    let (mut a, mut b) = two_sides();
    let older = chan(&mut a, "#x", st(1, 100), &[(A1, OP)]);
    older.modes.moderated = true;
    older.topic = Some(topic("old", 101));
    let newer = chan(&mut b, "#X", st(3, 200), &[(B1, OP), (B2, VOICE)]);
    newer.modes = ChannelModes {
        secret: true,
        limit: Some(5),
        ..ChannelModes::default()
    };
    newer.bans = BTreeMap::from([ban("*!*@a.host", 201)]);
    newer.topic = Some(topic("rider", 202));
    let out = merged(vec![a, b]).state;
    let c = &out.channels["#x"];
    assert_eq!(c.name, "#x");
    assert_eq!(c.created, st(1, 100));
    assert_eq!(
        c.modes,
        ChannelModes {
            moderated: true,
            ..ChannelModes::default()
        }
    );
    assert!(c.bans.is_empty());
    assert_eq!(c.topic, Some(topic("old", 101)));
    assert_eq!(
        members(&out, "#x"),
        vec![(A1, OP), (B1, PLAIN), (B2, PLAIN)]
    );
    assert!(out.users[&B1].channels.contains("#x"));
}

// ---- §2 row: Net Rider (m_burst.c 290-321, netride_modes 110-140) ----

#[test]
fn net_rider_table() {
    // (winner modes, newer instance key, newer members kicked)
    let cases: [(ChannelModes, Option<&str>, bool); 5] = [
        // +i: kicked (m_burst.c 312-313).
        (
            ChannelModes {
                invite_only: true,
                ..ChannelModes::default()
            },
            None,
            true,
        ),
        // +k and the newer side had no key: strcmp("", key) != 0 (m_burst.c 124-126).
        (
            ChannelModes {
                key: Some("sekrit".into()),
                ..ChannelModes::default()
            },
            None,
            true,
        ),
        // +k with another key: kicked.
        (
            ChannelModes {
                key: Some("sekrit".into()),
                ..ChannelModes::default()
            },
            Some("other"),
            true,
        ),
        // +k with the same key: not a net ride.
        (
            ChannelModes {
                key: Some("sekrit".into()),
                ..ChannelModes::default()
            },
            Some("sekrit"),
            false,
        ),
        // +l and +m do not count (netride_modes skips them).
        (
            ChannelModes {
                limit: Some(1),
                moderated: true,
                ..ChannelModes::default()
            },
            None,
            false,
        ),
    ];
    for (i, (modes, newer_key, kicked)) in cases.into_iter().enumerate() {
        let (mut a, mut b) = two_sides();
        chan(&mut a, "#x", st(1, 100), &[(A1, OP)]).modes = modes;
        let newer = chan(&mut b, "#x", st(3, 200), &[(B1, OP)]);
        newer.modes.key = newer_key.map(Into::into);
        newer.invites.insert(B2);
        let out = merged(vec![a, b]);
        let riders: BTreeSet<(String, SessionId)> = if kicked {
            BTreeSet::from([("#x".to_string(), B1)])
        } else {
            BTreeSet::new()
        };
        assert_eq!(out.net_riders, riders, "case {i}");
        let expected_members = if kicked {
            vec![(A1, OP)]
        } else {
            vec![(A1, OP), (B1, PLAIN)]
        };
        assert_eq!(members(&out.state, "#x"), expected_members, "case {i}");
        // Rogue invites are cleared only on a net ride (m_burst.c 302-303).
        assert_eq!(
            out.state.channels["#x"].invites.contains(&B2),
            !kicked,
            "case {i}"
        );
        assert!(
            !out.state.users[&B1].channels.contains("#x") || !kicked,
            "case {i}"
        );
    }
}

// ---- §2 row: merge, equal TS (strict IRCu: no fork base) ----

/// No fork base: every field counts as changed on both sides, which is IRCu's BURST into an equal-TS channel
/// (`m_burst.c` 361-364 MODE_PARSE_SET): flags ORed, the key that sorts first under `ircd_strcmp` (`channel.c`
/// 2566-2570), the smaller limit (`channel.c` 2452-2456), bans unioned with encompassed masks dropped
/// (`m_burst.c` 393-404), members unioned with their own status.
#[test]
fn equal_ts_without_base_is_ircu_burst() {
    let (mut a, mut b) = two_sides();
    let ca = chan(&mut a, "#x", st(1, 100), &[(A1, OP), (A2, PLAIN)]);
    ca.modes = ChannelModes {
        moderated: true,
        key: Some("Zeta".into()),
        limit: Some(20),
        ..ChannelModes::default()
    };
    ca.bans = BTreeMap::from([ban("*!*@*.evil", 1), ban("x!*@*", 2)]);
    let cb = chan(&mut b, "#x", st(1, 100), &[(B1, VOICE)]);
    cb.modes = ChannelModes {
        no_external: true,
        key: Some("alpha".into()),
        limit: Some(10),
        ..ChannelModes::default()
    };
    cb.bans = BTreeMap::from([ban("*!*@very.evil", 3), ban("y!*@*", 4)]);
    let out = merged(vec![a, b]).state;
    let c = &out.channels["#x"];
    assert_eq!(
        c.modes,
        ChannelModes {
            moderated: true,
            no_external: true,
            key: Some("alpha".into()),
            limit: Some(10),
            ..ChannelModes::default()
        }
    );
    assert_eq!(
        c.bans.keys().cloned().collect::<Vec<_>>(),
        vec!["*!*@*.evil", "x!*@*", "y!*@*"]
    );
    assert_eq!(
        members(&out, "#x"),
        vec![(A1, OP), (A2, PLAIN), (B1, VOICE)]
    );
}

/// `ircd_strcmp` is case-insensitive: "abc" and "ABD" compare as "abc" < "abd".
#[test]
fn equal_ts_key_order_is_case_insensitive() {
    let (mut a, mut b) = two_sides();
    chan(&mut a, "#x", st(1, 100), &[(A1, OP)]).modes.key = Some("ABD".into());
    chan(&mut b, "#x", st(1, 100), &[(B1, OP)]).modes.key = Some("abc".into());
    let out = merged(vec![a, b]).state;
    assert_eq!(out.channels["#x"].modes.key.as_deref(), Some("abc"));
}

/// `+s` and `+p` exclude each other (`channel.c` 3356-3363); ORed in a burst, `+s` stays.
#[test]
fn equal_ts_secret_beats_private() {
    let (mut a, mut b) = two_sides();
    chan(&mut a, "#x", st(1, 100), &[(A1, OP)]).modes.secret = true;
    chan(&mut b, "#x", st(1, 100), &[(B1, OP)]).modes.private = true;
    let out = merged(vec![a, b]).state;
    assert!(out.channels["#x"].modes.secret);
    assert!(!out.channels["#x"].modes.private);
}

// ---- §2 row: topic (m_topic.c 204-210 / burst topic) ----

#[test]
fn equal_ts_newer_topic_wins() {
    let (mut a, mut b) = two_sides();
    chan(&mut a, "#x", st(1, 100), &[(A1, OP)]).topic = Some(topic("from a", 300));
    chan(&mut b, "#x", st(1, 100), &[(B1, OP)]).topic = Some(topic("from b", 400));
    let out = merged(vec![a, b]).state;
    assert_eq!(out.channels["#x"].topic, Some(topic("from b", 400)));
}

// ---- Channel TS in whole seconds (rules version 2, rules::CHANNEL_TS_SECONDS_RULES) ----

/// Two instances of #x created in the same second (100) but at different stamps: A's at 100.2 s on server 1, +i with
/// key "k1", limit 20, a ban and an older topic, A1 opped; B's at 100.7 s on server 3, +m with key "j2", limit 5,
/// another ban and a newer topic, B1 opped, B2 voiced, an invite for A2. Both sides on rules `rules`.
fn same_second_pair(rules: u16) -> (State, State) {
    let (mut a, mut b) = two_sides();
    a.rules_version = rules;
    b.rules_version = rules;
    let ca = chan(&mut a, "#x", st(1, 100_200), &[(A1, OP)]);
    ca.modes = ChannelModes {
        invite_only: true,
        key: Some("k1".into()),
        limit: Some(20),
        ..ChannelModes::default()
    };
    ca.bans = BTreeMap::from([ban("*!*@a.evil", 1)]);
    ca.topic = Some(topic("from a", 100_300));
    let cb = chan(&mut b, "#x", st(3, 100_700), &[(B1, OP), (B2, VOICE)]);
    cb.modes = ChannelModes {
        moderated: true,
        key: Some("j2".into()),
        limit: Some(5),
        ..ChannelModes::default()
    };
    cb.bans = BTreeMap::from([ban("*!*@b.evil", 2)]);
    cb.topic = Some(topic("from b", 100_800));
    cb.invites.insert(A2);
    (a, b)
}

/// Rules 1 compares the full stamps: A's instance, older by half a second, wins alone, and B's has a newer TS: wiped,
/// and with `+i` and another key its members ride (`m_burst.c` 281-321).
#[test]
fn rules_1_same_second_older_stamp_wins_alone() {
    let (a, b) = same_second_pair(1);
    let out = merged(vec![a, b]);
    let c = &out.state.channels["#x"];
    assert_eq!(c.created, st(1, 100_200));
    assert_eq!(
        c.modes,
        ChannelModes {
            invite_only: true,
            key: Some("k1".into()),
            limit: Some(20),
            ..ChannelModes::default()
        }
    );
    assert_eq!(
        c.bans.keys().cloned().collect::<Vec<_>>(),
        vec!["*!*@a.evil"]
    );
    assert_eq!(c.topic, Some(topic("from a", 100_300)));
    assert!(c.invites.is_empty());
    assert_eq!(members(&out.state, "#x"), vec![(A1, OP)]);
    assert_eq!(
        out.net_riders,
        BTreeSet::from([("#x".to_string(), B1), ("#x".to_string(), B2)])
    );
}

/// Rules 2 compares TS in seconds as ircu2's `BURST` does: equal TS is a tie (`m_burst.c` 361-364 MODE_PARSE_SET),
/// so the instances merge as an equal-TS burst: flags ORed, the key that sorts first under `ircd_strcmp`
/// (`channel.c` 2566-2570), the smaller limit (`channel.c` 2452-2456), bans unioned, the newer topic, every member
/// with its own status and the invites kept; nobody is wiped or rides. The channel keeps the oldest stamp.
#[test]
fn rules_2_same_second_ties_as_an_equal_ts_burst() {
    let (a, b) = same_second_pair(2);
    for sides in [vec![a.clone(), b.clone()], vec![b, a]] {
        let out = merged(sides);
        let c = &out.state.channels["#x"];
        assert_eq!(c.created, st(1, 100_200));
        assert_eq!(
            c.modes,
            ChannelModes {
                invite_only: true,
                moderated: true,
                key: Some("j2".into()),
                limit: Some(5),
                ..ChannelModes::default()
            }
        );
        assert_eq!(
            c.bans.keys().cloned().collect::<Vec<_>>(),
            vec!["*!*@a.evil", "*!*@b.evil"]
        );
        assert_eq!(c.topic, Some(topic("from b", 100_800)));
        assert_eq!(c.invites, BTreeSet::from([A2]));
        assert_eq!(
            members(&out.state, "#x"),
            vec![(A1, OP), (B1, OP), (B2, VOICE)]
        );
        assert!(out.net_riders.is_empty());
        assert!(out.state.users[&B2].channels.contains("#x"));
    }
}

/// A TS adopted from P10 becomes a stamp of the adopting origin (`ts_stamp`), so the same TS taken in through two
/// origins differs only by server. Rules 1 lets the lower server's instance win alone; rules 2 ties, in either side
/// order.
#[test]
fn same_ts_adopted_through_two_origins() {
    for rules in [1, 2] {
        let (mut a, mut b) = two_sides();
        a.rules_version = rules;
        b.rules_version = rules;
        chan(&mut a, "#x", st(3, 100_000), &[(A1, OP)])
            .modes
            .moderated = true;
        chan(&mut b, "#x", st(1, 100_000), &[(B1, OP)])
            .modes
            .no_external = true;
        for sides in [vec![a.clone(), b.clone()], vec![b.clone(), a.clone()]] {
            let out = merged(sides).state;
            let c = &out.channels["#x"];
            assert_eq!(c.created, st(1, 100_000), "rules {rules}");
            assert!(c.modes.no_external, "rules {rules}");
            assert_eq!(c.modes.moderated, rules == 2, "rules {rules}");
            let a1 = if rules == 2 { OP } else { PLAIN };
            assert_eq!(
                members(&out, "#x"),
                vec![(A1, a1), (B1, OP)],
                "rules {rules}"
            );
        }
    }
}

/// On rules 2 an older second still wins, however close the stamps: 99.9 s against 100.0 s.
#[test]
fn rules_2_older_second_wins() {
    let (mut a, mut b) = two_sides();
    a.rules_version = 2;
    b.rules_version = 2;
    chan(&mut a, "#x", st(1, 100_000), &[(A1, OP)])
        .modes
        .moderated = true;
    chan(&mut b, "#x", st(3, 99_900), &[(B1, OP)])
        .modes
        .no_external = true;
    let out = merged(vec![a, b]).state;
    let c = &out.channels["#x"];
    assert_eq!(c.created, st(3, 99_900));
    assert_eq!(
        c.modes,
        ChannelModes {
            no_external: true,
            ..ChannelModes::default()
        }
    );
    assert_eq!(members(&out, "#x"), vec![(A1, PLAIN), (B1, OP)]);
}

// ---- §2 row: nick collision (m_nick.c 446-497) ----

#[test]
fn nick_collision_table() {
    // (A's user@IP, A's nick_ts in ms, B's user@IP, B's nick_ts in ms, survivors, kills). IRCu compares the nick TS
    // in seconds, the user name with `ircd_strcmp` and the IP (`m_nick.c` 408-449).
    type Row = (
        &'static str,
        u64,
        &'static str,
        u64,
        Vec<SessionId>,
        Vec<(SessionId, KillReason)>,
    );
    let rows: Vec<Row> = vec![
        // User or IP differ: the older nick survives, the newer is killed "overruled by older nick".
        (
            "a@10.0.0.1",
            10_000,
            "b@10.0.0.2",
            20_000,
            vec![A1],
            vec![(B1, KillReason::OverruledByOlderNick)],
        ),
        (
            "a@10.0.0.1",
            30_000,
            "b@10.0.0.2",
            20_000,
            vec![B1],
            vec![(A1, KillReason::OverruledByOlderNick)],
        ),
        // The same user name from another IP is another user.
        (
            "a@10.0.0.1",
            10_000,
            "a@10.0.0.2",
            20_000,
            vec![A1],
            vec![(B1, KillReason::OverruledByOlderNick)],
        ),
        // Same user name (case-insensitive) and IP: the newer survives (the user reconnected).
        (
            "a@10.0.0.1",
            10_000,
            "A@10.0.0.1",
            20_000,
            vec![B1],
            vec![(A1, KillReason::SameUserHost)],
        ),
        // Equal timestamps in seconds: both die (`m_nick.c` 476-495).
        (
            "a@10.0.0.1",
            10_000,
            "b@10.0.0.2",
            10_900,
            vec![],
            vec![
                (A1, KillReason::OverruledByOlderNick),
                (B1, KillReason::OverruledByOlderNick),
            ],
        ),
        (
            "a@10.0.0.1",
            10_100,
            "a@10.0.0.1",
            10_000,
            vec![],
            vec![
                (A1, KillReason::SameUserHost),
                (B1, KillReason::SameUserHost),
            ],
        ),
    ];
    for (i, (ua, ta, ub, tb, survivors, kills)) in rows.into_iter().enumerate() {
        let (ia, pa) = ua.split_once('@').expect("user@ip");
        let (ib, pb) = ub.split_once('@').expect("user@ip");
        let mut a = side(&[1, 2]);
        let mut b = side(&[3, 4]);
        user(&mut a, A1, "Nick", ia, "a.host", 1, ta);
        user(&mut b, B1, "nick", ib, "b.host", 3, tb);
        a.users.get_mut(&A1).expect("A1").ip = pa.into();
        b.users.get_mut(&B1).expect("B1").ip = pb.into();
        let out = merged(vec![a, b]);
        assert_eq!(
            out.state.users.keys().copied().collect::<Vec<_>>(),
            survivors,
            "row {i}"
        );
        assert_eq!(
            out.kills,
            kills.into_iter().collect::<BTreeMap<_, _>>(),
            "row {i}"
        );
        assert_eq!(out.state.nicks.len(), out.state.users.len(), "row {i}");
    }
    assert_eq!(
        KillReason::OverruledByOlderNick.text(),
        "overruled by older nick"
    );
    assert_eq!(
        KillReason::SameUserHost.text(),
        "nick collision from same user@host"
    );
}

#[test]
fn killed_users_leave_their_channels() {
    let mut a = side(&[1, 2]);
    let mut b = side(&[3, 4]);
    user(&mut a, A1, "nick", "a", "a.host", 1, 10_000);
    user(&mut b, B1, "nick", "b", "b.host", 3, 20_000);
    chan(&mut b, "#solo", st(3, 30_000), &[(B1, OP)]);
    let out = merged(vec![a, b]);
    assert_eq!(
        out.kills,
        BTreeMap::from([(B1, KillReason::OverruledByOlderNick)])
    );
    assert!(out.state.channels.is_empty());
}

/// The same session on two sides is one user (Hydra), not a collision: the later `nick_ts` keeps its nick.
#[test]
fn same_session_on_two_sides_merges() {
    let mut a = side(&[1, 2]);
    let mut b = side(&[3, 4]);
    user(&mut a, A1, "early", "a", "a.host", 1, 10);
    user(&mut b, A1, "late", "a", "a.host", 1, 20);
    chan(&mut a, "#x", st(1, 5), &[(A1, OP)]);
    chan(&mut b, "#y", st(3, 6), &[(A1, OP)]);
    let out = merged(vec![a, b]);
    assert!(out.kills.is_empty());
    assert_eq!(out.state.users[&A1].nick, "late");
    assert_eq!(out.state.nicks, BTreeMap::from([("late".to_string(), A1)]));
    assert_eq!(
        out.state.users[&A1].channels,
        BTreeSet::from(["#x".to_string(), "#y".to_string()])
    );
}

/// A user's account is set once and never cleared (ircu2 `ms_account`, `m_account.c` 140-186): an account one side
/// gave the user during the split (services' `AC` reaching the border's side) stays whichever record keeps the rest,
/// with its first non-zero id; another name than the kept record's is no rename.
#[test]
fn an_account_set_on_either_side_stays() {
    for account_side in [0, 1] {
        let mut sides = [side(&[1, 2]), side(&[3, 4])];
        for s in &mut sides {
            user(s, A1, "nick", "a", "a.host", 1, 10);
        }
        let u = sides[account_side].users.get_mut(&A1).expect("A1");
        u.account = Some("acct".into());
        u.account_meta = AccountMeta { id: 42, flags: 0 };
        let [a, b] = sides;
        let out = merged(vec![a.clone(), b.clone()]).state;
        assert_eq!(
            out.users[&A1].account.as_deref(),
            Some("acct"),
            "{account_side}"
        );
        assert_eq!(out.users[&A1].account_meta.id, 42, "{account_side}");
        let swapped = merged(vec![b, a]).state;
        assert_eq!(swapped.users[&A1], out.users[&A1], "order-free");
    }
    // Two names: the kept record's (`m_account.c` 147-150: no rename).
    let mut a = side(&[1, 2]);
    let mut b = side(&[3, 4]);
    user(&mut a, A1, "nick", "a", "a.host", 1, 10);
    user(&mut b, A1, "nick", "a", "a.host", 1, 10);
    a.users.get_mut(&A1).expect("A1").account = Some("one".into());
    b.users.get_mut(&A1).expect("A1").account = Some("two".into());
    let one = merged(vec![a.clone(), b.clone()]).state.users[&A1]
        .account
        .clone();
    let two = merged(vec![b, a]).state.users[&A1].account.clone();
    assert_eq!(one, two);
}

// ---- Three-way merge for equal TS (Addendum A4) ----

/// A pre-split channel with +i, +k, a ban and a topic; both sides forked from it.
fn forked_pair() -> (State, State) {
    let (mut a, mut b) = two_sides();
    for (s, m) in [(&mut a, A1), (&mut b, B1)] {
        let c = chan(s, "#x", st(1, 100), &[(m, OP)]);
        c.modes = ChannelModes {
            invite_only: true,
            key: Some("base".into()),
            limit: Some(50),
            ..ChannelModes::default()
        };
        c.bans = BTreeMap::from([ban("*!*@bad", 1)]);
        c.topic = Some(topic("base", 2));
        fork_here(s);
    }
    (a, b)
}

#[test]
fn three_way_neither_changed_keeps_the_base() {
    let (a, b) = forked_pair();
    let base = a.channels["#x"].clone();
    let out = merged(vec![a, b]).state;
    let c = &out.channels["#x"];
    assert_eq!(c.modes, base.modes);
    assert_eq!(c.bans, base.bans);
    assert_eq!(c.topic, base.topic);
    assert!(
        out.fork_base.is_empty(),
        "the merged fork's bases are consumed"
    );
}

/// One-sided removals survive (strict IRCu would OR +i back in, keep the key and the ban).
#[test]
fn three_way_one_sided_removals_win() {
    let (mut a, b) = forked_pair();
    let c = a.channels.get_mut("#x").expect("chan");
    c.modes.invite_only = false;
    c.modes.key = None;
    c.modes.limit = None;
    c.bans.clear();
    c.topic = None;
    let out = merged(vec![a, b]).state;
    let c = &out.channels["#x"];
    assert_eq!(c.modes, ChannelModes::default());
    assert!(c.bans.is_empty());
    assert_eq!(c.topic, None);
}

/// Changes on both sides fall back to the IRCu rule per field.
#[test]
fn three_way_both_changed_uses_ircu_rule() {
    let (mut a, mut b) = forked_pair();
    {
        let c = a.channels.get_mut("#x").expect("chan");
        c.modes.key = Some("zzz".into());
        c.modes.limit = Some(30);
        c.modes.moderated = true;
        c.bans.insert(ban("*!*@*.net", 5).0, ban("*!*@*.net", 5).1);
        c.topic = Some(topic("a", 10));
    }
    {
        let c = b.channels.get_mut("#x").expect("chan");
        c.modes.key = Some("aaa".into());
        c.modes.limit = Some(40);
        c.bans.insert(ban("*!*@x.net", 6).0, ban("*!*@x.net", 6).1);
        c.topic = Some(topic("b", 11));
    }
    let out = merged(vec![a, b]).state;
    let c = &out.channels["#x"];
    assert_eq!(c.modes.key.as_deref(), Some("aaa"));
    assert_eq!(c.modes.limit, Some(30));
    // Only A changed +m: one-sided, taken. +i nobody changed: base.
    assert!(c.modes.moderated && c.modes.invite_only);
    // *!*@x.net is encompassed by *!*@*.net and dropped.
    assert_eq!(
        c.bans.keys().cloned().collect::<Vec<_>>(),
        vec!["*!*@*.net", "*!*@bad"]
    );
    assert_eq!(c.topic, Some(topic("b", 11)));
}

/// Different TS with a fork base: a member who held op in the older instance at its side's fork keeps op even
/// though it is on the newer side (e.g. its side lost the channel and recreated it).
#[test]
fn three_way_fork_op_in_older_instance_keeps_op() {
    let (mut a, mut b) = two_sides();
    // Before the split, #x (created 100) had A1 and B1 as ops; B's copy of the base records that.
    chan(&mut a, "#x", st(1, 100), &[(A1, OP)]);
    chan(&mut b, "#x", st(1, 100), &[(B1, OP), (B2, PLAIN)]);
    fork_here(&mut b);
    // On B everybody left; B1 and B2 recreated #x later.
    b.channels.clear();
    for u in b.users.values_mut() {
        u.channels.clear();
    }
    chan(&mut b, "#x", st(3, 900), &[(B1, OP), (B2, OP)]);
    let out = merged(vec![a, b]).state;
    assert_eq!(out.channels["#x"].created, st(1, 100));
    assert_eq!(members(&out, "#x"), vec![(A1, OP), (B1, OP), (B2, PLAIN)]);
}

// ---- Lattice fields ----

#[test]
fn lattice_fields_merge() {
    let (mut a, mut b) = two_sides();
    a.rules_version = 4;
    b.rules_version = 5;
    a.restarted.insert(ServerId(3), Incarnation(2));
    a.absent_since = BTreeMap::from([(ServerId(3), st(1, 50)), (ServerId(9), st(1, 70))]);
    b.absent_since = BTreeMap::from([(ServerId(1), st(3, 40)), (ServerId(9), st(3, 60))]);
    b.probes.insert((o(3), 7));
    let out = merged(vec![a, b]).state;
    assert_eq!(out.rules_version, 5);
    // B's users are of incarnation 1 of server 3, which restarted (A saw incarnation 2 begin).
    assert_eq!(out.users.keys().copied().collect::<Vec<_>>(), vec![A1, A2]);
    assert_eq!(
        out.restarted,
        BTreeMap::from([(ServerId(3), Incarnation(2))])
    );
    // Servers of a merging side are present again; 9 stays absent since the earliest mark.
    assert_eq!(out.absent_since, BTreeMap::from([(ServerId(9), st(3, 60))]));
    assert_eq!(out.side, Some(servers(&[1, 2, 3, 4])));
    assert!(out.probes.contains(&(o(3), 7)));
}

// ---- Apply Merge through a blob source ----

#[test]
fn apply_merge_takes_blobs_by_hash_and_needs_them_all() {
    let (mut a, mut b) = two_sides();
    chan(&mut a, "#x", st(1, 100), &[(A1, OP)]);
    chan(&mut b, "#x", st(3, 200), &[(B1, OP)]);
    let blobs: BTreeMap<[u8; 32], SideState> = [a.clone(), b.clone()]
        .into_iter()
        .map(|state| {
            let s = SideState { state };
            (s.hash(), s)
        })
        .collect();
    let refs: Vec<SideRef> = blobs
        .iter()
        .map(|(hash, s)| SideRef {
            side: s.state.side.clone().unwrap_or_default(),
            cut: BTreeMap::new(),
            max_stamp: Stamp::ZERO,
            hash: *hash,
        })
        .collect();
    let ev = event(
        1,
        200,
        1000,
        None,
        Payload::Merge {
            sides: refs.clone(),
        },
    );
    let mut s = a.clone();
    assert_eq!(apply_with(&mut s, &ev, &blobs), Ok(()));
    assert_eq!(s, merged(vec![a.clone(), b.clone()]).state);
    assert_eq!(members(&s, "#x"), vec![(A1, OP), (B1, PLAIN)]);

    // Plain apply has no blobs: nothing changes.
    let mut plain = a.clone();
    apply(&mut plain, &ev);
    assert_eq!(plain, a);
    // A missing blob is reported and leaves the state alone.
    let mut one: BTreeMap<[u8; 32], SideState> = blobs.clone();
    let missing = refs[1].hash;
    one.remove(&missing);
    let mut s = a.clone();
    assert_eq!(
        apply_with(&mut s, &ev, &one),
        Err(MissingBlob { hash: missing })
    );
    assert_eq!(s, a);
    let _: &dyn BlobSource = &blobs;
}

/// A `Merge` whose collision kills users records them in `State::nick_kills` with the reason, for the client
/// layer and the P10 border; the record takes no part in the state's equality.
#[test]
fn apply_merge_records_its_collision_kills() {
    const A9: SessionId = SessionId(0xa9);
    const B9: SessionId = SessionId(0xb9);
    let (mut a, mut b) = two_sides();
    user(&mut a, A9, "nick", "a", "a.host", 1, 10_000);
    user(&mut b, B9, "nick", "b", "b.host", 3, 20_000);
    let blobs: BTreeMap<[u8; 32], SideState> = [a.clone(), b.clone()]
        .into_iter()
        .map(|state| {
            let s = SideState { state };
            (s.hash(), s)
        })
        .collect();
    let refs: Vec<SideRef> = blobs
        .iter()
        .map(|(hash, s)| SideRef {
            side: s.state.side.clone().unwrap_or_default(),
            cut: BTreeMap::new(),
            max_stamp: Stamp::ZERO,
            hash: *hash,
        })
        .collect();
    let ev = event(1, 200, 30_000, None, Payload::Merge { sides: refs });
    let mut s = a.clone();
    assert_eq!(apply_with(&mut s, &ev, &blobs), Ok(()));
    assert!(s.users.contains_key(&A9) && !s.users.contains_key(&B9));
    assert_eq!(
        s.nick_kills.get(B9),
        Some(&KillReason::OverruledByOlderNick)
    );
    assert_eq!(s.nick_kills.get(A9), None);
    assert_eq!(s, merged(vec![a, b]).state);
}

// ---- Properties ----

const SERVERS: [u32; 4] = [1, 2, 3, 4];

/// A random pre-split network state with users on servers 1-4 in channels #c0-#c3, built through `apply` so it is
/// consistent.
fn arb_network() -> impl Strategy<Value = State> {
    let users = prop::collection::vec((0usize..4, 0u8..6, any::<bool>()), 0..10);
    let joins = prop::collection::vec((0usize..10, 0u8..4), 0..20);
    let modes = prop::collection::vec((0usize..10, 0u8..4, 0u8..6), 0..10);
    (users, joins, modes).prop_map(|(users, joins, modes)| {
        let mut s = State::new();
        let mut seq = 0u64;
        let mut next = |server: u32, session: Option<SessionId>, payload: Payload| {
            seq += 1;
            event(server, seq, 1000 + seq, session, payload)
        };
        let mut sids = Vec::new();
        for (i, (server, nick, inv)) in users.iter().enumerate() {
            let sid = SessionId(0x100 + i as u128);
            let server = SERVERS[*server];
            sids.push((sid, server));
            let ev = next(
                server,
                Some(sid),
                Payload::UserRegister {
                    session: sid,
                    nick: format!("n{nick}"),
                    ident: format!("i{}", nick % 2),
                    host: "h".into(),
                    realname: String::new(),
                    account: None,
                    invisible: *inv,
                },
            );
            apply(&mut s, &ev);
        }
        for (u, c) in joins {
            if let Some((sid, server)) = sids.get(u) {
                let ev = next(
                    *server,
                    Some(*sid),
                    Payload::ChannelJoin {
                        session: *sid,
                        channel: format!("#c{c}"),
                        key: None,
                    },
                );
                apply(&mut s, &ev);
            }
        }
        for (u, c, m) in modes {
            if let Some((sid, server)) = sids.get(u) {
                use ircu3_core::event::{ChanFlag, ModeChange};
                let change = match m {
                    0 => ModeChange::Flag {
                        flag: ChanFlag::InviteOnly,
                        on: true,
                    },
                    1 => ModeChange::Key(Some(format!("k{u}"))),
                    2 => ModeChange::Limit(Some(u as u32 + 1)),
                    3 => ModeChange::Ban {
                        mask: format!("n{u}!*@*"),
                        on: true,
                    },
                    4 => ModeChange::Flag {
                        flag: ChanFlag::Moderated,
                        on: true,
                    },
                    _ => ModeChange::Op {
                        target: sids[(u + 1) % sids.len()].0,
                        on: true,
                    },
                };
                let ev = next(
                    *server,
                    Some(*sid),
                    Payload::ChannelMode {
                        session: *sid,
                        channel: format!("#c{c}"),
                        changes: vec![change],
                    },
                );
                apply(&mut s, &ev);
            }
        }
        s
    })
}

/// Splits `base` into sides by `assign` (server index -> side number), ends the soft split of the sides `netsplit`
/// picks, applies a few events per side (by its own users), and returns the sides.
fn arb_sides() -> impl Strategy<Value = Vec<State>> {
    arb_sides_with(prop::collection::vec(any::<bool>(), 3))
}

/// [`arb_sides`] with the choice of the sides that end their soft split.
fn arb_sides_with(
    netsplit_of: impl Strategy<Value = Vec<bool>>,
) -> impl Strategy<Value = Vec<State>> {
    (
        arb_network(),
        prop::collection::vec(0usize..3, 4),
        prop::collection::vec((0usize..3, 0usize..12, 0u8..5, 0u8..4), 0..12),
        netsplit_of,
    )
        .prop_map(|(base, assign, edits, netsplit_of)| {
            let mut groups: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
            for (i, g) in assign.iter().enumerate() {
                groups.entry(*g).or_default().push(SERVERS[i]);
            }
            let mut sides: Vec<State> = groups
                .iter()
                .map(|(g, members)| {
                    let mut s = base.clone();
                    apply(&mut s, &partition(members[0], 5000, members));
                    if netsplit_of.get(*g).copied().unwrap_or(false) {
                        let cut: Vec<u32> = SERVERS
                            .iter()
                            .copied()
                            .filter(|x| !members.contains(x))
                            .collect();
                        apply(&mut s, &netsplit(members[0], 5001, &cut));
                    }
                    s
                })
                .collect();
            for (n, (side_i, user_i, kind, c)) in edits.into_iter().enumerate() {
                let Some(s) = sides.get_mut(side_i % groups.len().max(1)) else {
                    continue;
                };
                // A soft user's own events never reach this side.
                let users: Vec<(SessionId, u32)> = s
                    .users
                    .iter()
                    .filter(|(_, u)| !rules::is_soft(s, u))
                    .map(|(k, u)| (*k, u.owner.server.0))
                    .collect();
                let Some((sid, server)) = users.get(user_i % users.len().max(1)).copied() else {
                    continue;
                };
                let seq = 1000 + n as u64;
                let wall = 6000 + n as u64;
                let payload = match kind {
                    0 => Payload::ChannelPart {
                        session: sid,
                        channel: format!("#c{c}"),
                        reason: String::new(),
                    },
                    1 => Payload::ChannelJoin {
                        session: sid,
                        channel: format!("#c{c}"),
                        key: None,
                    },
                    2 => Payload::NickChange {
                        session: sid,
                        nick: format!("n{c}"),
                    },
                    3 => Payload::ChannelTopic {
                        session: sid,
                        channel: format!("#c{c}"),
                        text: format!("t{n}"),
                    },
                    _ => Payload::ChannelMode {
                        session: sid,
                        channel: format!("#c{c}"),
                        changes: vec![ircu3_core::event::ModeChange::Ban {
                            mask: "n1!*@*".into(),
                            on: false,
                        }],
                    },
                };
                apply(s, &event(server, seq, wall, Some(sid), payload));
            }
            sides
        })
}

fn check_invariants(s: &State) -> Result<(), TestCaseError> {
    prop_assert_eq!(s.validate(), Ok(()));
    // Reverse index both ways (validate), no empty channel, nicks unique by casefold (validate's nick index).
    prop_assert!(s.channels.values().all(|c| !c.members.is_empty()));
    let folded: BTreeSet<String> = s
        .users
        .values()
        .map(|u| rules::casefold_rfc1459(&u.nick))
        .collect();
    prop_assert_eq!(folded.len(), s.users.len());
    // Ops are members (status lives on the membership), invites are not members.
    for c in s.channels.values() {
        prop_assert!(c.invites.iter().all(|i| !c.members.contains_key(i)));
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// `Partition` keeps every user and channel, the users outside the side soft; the `Netsplit` after it removes
    /// exactly the users not on the side, and both keep every invariant.
    #[test]
    fn partition_then_netsplit_removes_exactly_non_side_users(base in arb_network(), keep in prop::collection::btree_set(0usize..4, 1..4)) {
        let side_ids: Vec<u32> = keep.iter().map(|i| SERVERS[*i]).collect();
        let cut: Vec<u32> = SERVERS.iter().copied().filter(|s| !side_ids.contains(s)).collect();
        let mut s = base.clone();
        apply(&mut s, &partition(side_ids[0], 5000, &side_ids));
        prop_assert_eq!(&s.users, &base.users);
        prop_assert_eq!(&s.channels, &base.channels);
        prop_assert_eq!(&s.nicks, &base.nicks);
        let soft: BTreeSet<u32> = base
            .users
            .values()
            .map(|u| u.owner.server.0)
            .filter(|s| !side_ids.contains(s))
            .collect();
        for server in &soft {
            prop_assert!(s.soft_split.contains_key(&ServerId(*server)));
        }
        check_invariants(&s)?;
        // A Netsplit from outside the side changes nothing.
        let before = s.clone();
        if let Some(far) = cut.first() {
            apply(&mut s, &netsplit(*far, 5001, &cut));
            prop_assert_eq!(&s, &before);
        }
        apply(&mut s, &netsplit(side_ids[0], 5002, &cut));
        prop_assert!(s.soft_split.is_empty());
        // Idempotent.
        let once = s.clone();
        apply(&mut s, &netsplit(side_ids[0], 5003, &cut));
        prop_assert_eq!(&s, &once);
        let expected: BTreeSet<SessionId> = base
            .users
            .iter()
            .filter(|(_, u)| side_ids.contains(&u.owner.server.0))
            .map(|(k, _)| *k)
            .collect();
        prop_assert_eq!(s.users.keys().copied().collect::<BTreeSet<_>>(), expected);
        for (sid, u) in &s.users {
            // Partition only changes the reverse index of the users it keeps.
            let expected = User { channels: u.channels.clone(), ..base.users[sid].clone() };
            prop_assert_eq!(u, &expected);
        }
        check_invariants(&s)?;
    }

    /// The merge does not depend on the order of the sides, and keeps every invariant.
    #[test]
    fn merge_is_permutation_invariant_and_keeps_invariants(sides in arb_sides(), rot in 0usize..4) {
        let fwd = merged(sides.clone());
        let mut rev = sides.clone();
        rev.reverse();
        let mut rotated = sides.clone();
        let n = rotated.len();
        rotated.rotate_left(rot % n.max(1));
        prop_assert_eq!(&merged(rev).state, &fwd.state);
        prop_assert_eq!(merged(rotated.clone()).state.hash(), fwd.state.hash());
        prop_assert_eq!(&merged(rotated).state, &fwd.state);
        let mut doubled = sides.clone();
        doubled.extend(sides.iter().cloned());
        prop_assert_eq!(&merged(doubled).state, &fwd.state);
        // One side alone (a checkpoint) merges to itself, fork bases and all.
        for s in &sides {
            let alone = merged(vec![s.clone()]);
            prop_assert_eq!(&alone.state, s);
            prop_assert!(alone.kills.is_empty() && alone.net_riders.is_empty());
        }
        check_invariants(&fwd.state)?;
        // Every surviving user of every side is in the result unless killed.
        for s in &sides {
            for sid in s.users.keys() {
                prop_assert!(
                    fwd.state.users.contains_key(sid)
                        || fwd.kills.contains_key(sid)
                        || fwd.soft_gone.contains(sid)
                );
            }
        }
    }

    /// Soft copies change nothing a merge decides when every user's own side merges too: merging the sides as they
    /// are equals merging them with their soft users taken out ([`project`]), apart from the soft members a side
    /// recorded at its fork. Cases where a channel lives on a side only through soft members while that side changed
    /// it are left out: there the soft side's change (which a netsplit would have lost) is meant to stand.
    #[test]
    fn soft_copies_merge_as_their_own_sides_hold_them(
        sides in arb_sides_with(Just(vec![false; 3])),
    ) {
        prop_assume!(sides.iter().all(|s| !changed_soft_only_channel(s)));
        let soft = merged(sides.clone());
        let projected = merged(sides.iter().map(project).collect());
        prop_assert_eq!(&soft.kills, &projected.kills);
        prop_assert_eq!(&soft.net_riders, &projected.net_riders);
        prop_assert_eq!(&soft.glined, &projected.glined);
        prop_assert_eq!(soft.hydra_merge_conflict, projected.hydra_merge_conflict);
        prop_assert!(soft.state.soft_split.is_empty() && soft.state.soft_kills.is_empty());
        prop_assert_eq!(without_soft_bases(soft.state), without_soft_bases(projected.state));
    }
}

/// `s` with its soft users taken out (channels left empty go) and no soft split: the side as if its soft users had
/// been netsplit, keeping everything else.
fn project(s: &State) -> State {
    let mut out = s.clone();
    let soft: Vec<SessionId> = s
        .users
        .iter()
        .filter(|(_, u)| rules::is_soft(s, u))
        .map(|(sid, _)| *sid)
        .collect();
    for sid in soft {
        let Some(u) = out.users.remove(&sid) else {
            continue;
        };
        out.nicks.remove(&rules::casefold_rfc1459(&u.nick));
        for key in &u.channels {
            if let Some(c) = out.channels.get_mut(key) {
                c.members.remove(&sid);
                if c.members.is_empty() {
                    out.channels.remove(key);
                }
            }
        }
    }
    out.soft_split.clear();
    without_soft_bases(out)
}

fn without_soft_bases(mut s: State) -> State {
    for base in &mut s.fork_base {
        for c in base.channels.values_mut() {
            c.soft_members.clear();
        }
    }
    s
}

/// `s` has a channel whose members are all soft users and that differs from its fork base (another membership, or
/// other modes, topic or lists): one its side changed while only soft members kept it.
fn changed_soft_only_channel(s: &State) -> bool {
    let base = s.fork_base.last();
    s.channels.iter().any(|(key, c)| {
        let all_soft = c
            .members
            .keys()
            .all(|sid| s.users.get(sid).is_some_and(|u| rules::is_soft(s, u)));
        let unchanged = base
            .and_then(|b| b.channels.get(key))
            .filter(|b| b.created == c.created)
            .is_some_and(|b| {
                let now = ChannelBase::of(c);
                c.members == b.soft_members
                    && now.modes == b.modes
                    && now.topic == b.topic
                    && now.bans == b.bans
                    && now.excepts == b.excepts
            });
        all_soft && !unchanged
    })
}

// ---- Helpers of the rules above ----

/// `mmatch(old, new)` (ircu2 `match.c`): `*` in old covers anything, `?` any char but `*`; new's wildcards need
/// the same wildcard or a `*` in old.
#[test]
fn encompasses_table() {
    use ircu3_core::merge::encompasses;
    let rows = [
        ("*!*@*.evil", "*!*@very.evil", true),
        ("*!*@very.evil", "*!*@*.evil", false),
        ("*", "anything!*@*", true),
        ("a?c!*@*", "abc!*@*", true),
        ("a?c!*@*", "a*c!*@*", false),
        ("a*c!*@*", "a?c!*@*", true),
        ("x!*@*", "y!*@*", false),
        ("same", "same", true),
        ("SAME", "same", true),
        // `\*`, `\?` and `\\` are literal characters: only `*`/`?` or the same escape cover them.
        ("a\\*b", "a\\*b", true),
        ("a*b", "a\\*b", true),
        ("a?b", "a\\*b", true),
        ("a\\*b", "a*b", false),
        ("a\\*b", "axb", false),
        ("a\\?b", "a?b", false),
        ("a?b", "a\\?b", true),
        ("a\\\\b", "a\\b", true),
        ("a\\b", "a\\\\b", true),
        ("a|b", "a\\\\b", true),
        // `?` is one byte.
        ("a?", "aé", false),
        ("a??", "aé", true),
    ];
    for (old, new, expected) in rows {
        assert_eq!(encompasses(old, new), expected, "{old} vs {new}");
    }
}

proptest! {
    /// Soundness: when `old` encompasses `new`, `old` matches every text `new` matches.
    #[test]
    fn encompasses_is_sound(
        old in "[ab*?\\\\]{0,6}",
        new in "[ab*?\\\\]{0,6}",
        text in "[ab*?\\\\]{0,6}",
    ) {
        if ircu3_core::merge::encompasses(&old, &new) && rules::mask_matches_casefold(&new, &text) {
            prop_assert!(rules::mask_matches_casefold(&old, &text), "{:?} {:?} {:?}", old, new, text);
        }
        prop_assert!(ircu3_core::merge::encompasses(&old, &old));
    }
}

#[test]
fn drop_encompassed_is_order_free_and_keeps_one_of_mutual_masks() {
    use ircu3_core::merge::drop_encompassed;
    let mut list: BTreeMap<String, ListEntry> = BTreeMap::from([
        ban("a*", 1),
        ban("a**", 2),
        ban("ab", 3),
        ban("b?", 4),
        ban("bc", 5),
        ban("zz", 6),
    ]);
    drop_encompassed(&mut list);
    assert_eq!(
        list.keys().cloned().collect::<Vec<_>>(),
        vec!["a*", "b?", "zz"]
    );
}

#[test]
fn nick_ts_is_set_at_registration_and_nick_change() {
    let mut s = State::new();
    apply(
        &mut s,
        &event(
            1,
            1,
            100,
            Some(A1),
            Payload::UserRegister {
                session: A1,
                nick: "alice".into(),
                ident: "a".into(),
                host: "h".into(),
                realname: String::new(),
                account: None,
                invisible: false,
            },
        ),
    );
    assert_eq!(s.users[&A1].nick_ts, st(1, 100));
    apply(
        &mut s,
        &event(
            1,
            2,
            250,
            Some(A1),
            Payload::NickChange {
                session: A1,
                nick: "alicia".into(),
            },
        ),
    );
    assert_eq!(s.users[&A1].nick_ts, st(1, 250));
}

// ---- Net Rider parity, user fields, G-lines ----

fn global_oper() -> Option<OperGrant> {
    Some(OperGrant::Service {
        class: "oper".into(),
        scope: None,
    })
}

/// An operator whose class holds few privileges and whose scope is one server: still an operator (`IsAnOper`).
fn local_oper() -> Option<OperGrant> {
    Some(OperGrant::Service {
        class: "helper".into(),
        scope: Some(OperScope::Servers(vec![ServerId(1)])),
    })
}

/// Net Rider parity (ircu2 `m_burst.c` 281-321 with `netride_modes` 110-140): the winner's `+i`, `+k` with another
/// key, `+r` or `+Z` is a net ride. On a key mismatch every newer member is kicked; otherwise `+i` kicks all but
/// operators (`IsAnOper`; here the replicated global operators), `+r` those without an account (`IsAccount`), `+Z`
/// those not on TLS (`IsTLS`) — `m_burst.c` 303-310. The newer side's invites go on any net ride
/// (`mode_invite_clear`, 302). Bans are no trigger.
#[test]
fn net_rider_parity_table() {
    type Who = fn(&mut User);
    let plain: Who = |_| {};
    let global: Who = |u| u.oper = global_oper();
    let local: Who = |u| u.oper = local_oper();
    let account: Who = |u| u.account = Some("acct".into());
    let tls: Who = |u| u.umodes.tls = true;
    let all: Who = |u| {
        u.oper = global_oper();
        u.account = Some("acct".into());
        u.umodes.tls = true;
    };
    let with = |f: fn(&mut ChannelModes)| {
        let mut m = ChannelModes::default();
        f(&mut m);
        m
    };
    // (case, winner modes, newer key, newer member, kicked, invites cleared)
    type Case = (
        &'static str,
        ChannelModes,
        Option<&'static str>,
        Who,
        bool,
        bool,
    );
    let cases: Vec<Case> = vec![
        (
            "+i plain",
            with(|m| m.invite_only = true),
            None,
            plain,
            true,
            true,
        ),
        (
            "+i global oper",
            with(|m| m.invite_only = true),
            None,
            global,
            false,
            true,
        ),
        (
            "+i scoped helper oper (IsAnOper exempts every operator)",
            with(|m| m.invite_only = true),
            None,
            local,
            false,
            true,
        ),
        (
            "+r no account",
            with(|m| m.reg_only = true),
            None,
            plain,
            true,
            true,
        ),
        (
            "+r account",
            with(|m| m.reg_only = true),
            None,
            account,
            false,
            true,
        ),
        (
            "+r oper",
            with(|m| m.reg_only = true),
            None,
            global,
            true,
            true,
        ),
        (
            "+Z no TLS",
            with(|m| m.tls_only = true),
            None,
            account,
            true,
            true,
        ),
        (
            "+Z TLS",
            with(|m| m.tls_only = true),
            None,
            tls,
            false,
            true,
        ),
        (
            "+i+r+Z all three",
            with(|m| {
                m.invite_only = true;
                m.reg_only = true;
                m.tls_only = true
            }),
            None,
            all,
            false,
            true,
        ),
        (
            "+i+Z oper without TLS",
            with(|m| {
                m.invite_only = true;
                m.tls_only = true
            }),
            None,
            global,
            true,
            true,
        ),
        (
            "+k mismatch kicks even an oper",
            with(|m| m.key = Some("k".into())),
            Some("x"),
            all,
            true,
            true,
        ),
        (
            "+k same key",
            with(|m| m.key = Some("k".into())),
            Some("k"),
            plain,
            false,
            false,
        ),
        (
            "+M +D +c +C +u +R are no trigger",
            with(|m| {
                m.moderate_noreg = true;
                m.del_joins = true;
                m.no_colour = true;
                m.no_ctcp = true;
                m.no_part_msgs = true;
                m.registered = true;
            }),
            None,
            plain,
            false,
            false,
        ),
    ];
    for (name, modes, newer_key, who, kicked, cleared) in cases {
        let (mut a, mut b) = two_sides();
        chan(&mut a, "#x", st(1, 100), &[(A1, OP)]).modes = modes;
        who(b.users.get_mut(&B1).expect("B1"));
        let newer = chan(&mut b, "#x", st(3, 200), &[(B1, OP)]);
        newer.modes.key = newer_key.map(Into::into);
        newer.invites.insert(B2);
        let out = merged(vec![a, b]);
        let riders: BTreeSet<(String, SessionId)> = if kicked {
            BTreeSet::from([("#x".to_string(), B1)])
        } else {
            BTreeSet::new()
        };
        assert_eq!(out.net_riders, riders, "{name}");
        let expected = if kicked {
            vec![(A1, OP)]
        } else {
            vec![(A1, OP), (B1, PLAIN)]
        };
        assert_eq!(members(&out.state, "#x"), expected, "{name}");
        assert_eq!(
            out.state.channels["#x"].invites.contains(&B2),
            !cleared,
            "{name}"
        );
    }
}

/// The Net Rider exemption of operators reads only the replicated `User::oper`.
#[test]
fn net_rider_oper_exemption_reads_the_replicated_state() {
    let (mut a, mut b) = two_sides();
    chan(&mut a, "#x", st(1, 100), &[(A1, OP)])
        .modes
        .invite_only = true;
    chan(&mut b, "#x", st(3, 200), &[(B1, OP), (B2, PLAIN)]);
    b.users.get_mut(&B2).expect("B2").oper = global_oper();
    let out = merged(vec![a, b]);
    assert_eq!(out.net_riders, BTreeSet::from([("#x".to_string(), B1)]));
    assert_eq!(members(&out.state, "#x"), vec![(A1, OP), (B2, PLAIN)]);
}

/// The channel flags `rDRcCuMZ` merge like IRCu's other flags (burst modes OR, `m_burst.c` 336-345, with the three-way rule
/// of Addendum A4): set on either equal-TS side, set; one side's `-r` against an unchanged base survives.
#[test]
fn channel_flags_merge_by_or_and_three_way() {
    let (mut a, mut b) = two_sides();
    let ca = chan(&mut a, "#x", st(1, 100), &[(A1, OP)]);
    ca.modes.reg_only = true;
    ca.modes.tls_only = true;
    let cb = chan(&mut b, "#x", st(1, 100), &[(B1, OP)]);
    cb.modes.del_joins = true;
    cb.modes.moderate_noreg = true;
    let out = merged(vec![a, b]).state;
    let m = &out.channels["#x"].modes;
    assert!(m.reg_only && m.tls_only && m.del_joins && m.moderate_noreg);
    assert!(!m.no_colour && !m.no_ctcp && !m.registered && !m.no_part_msgs);

    // Three-way: both had +r +c at the fork; A removed +r, B changed nothing: -r survives, +c stays.
    let mut whole = whole();
    {
        let c = whole.channels.get_mut("#both").expect("#both");
        c.modes.reg_only = true;
        c.modes.no_colour = true;
    }
    let mut a = whole.clone();
    apply(&mut a, &partition(1, 500, &[1, 2]));
    let mut b = whole;
    apply(&mut b, &partition(3, 500, &[3, 4]));
    a.channels.get_mut("#both").expect("#both").modes.reg_only = false;
    let out = merged(vec![a, b]).state;
    let m = &out.channels["#both"].modes;
    assert!(!m.reg_only, "a one-sided -r survives");
    assert!(m.no_colour);
}

/// A member's `delayed` (IRCu's `CHFL_DELAYED`) is the AND over the instances that have it: revealed on any side is
/// revealed (a JOIN once shown cannot be hidden again).
#[test]
fn delayed_membership_is_the_and_over_instances() {
    let (mut a, mut b) = two_sides();
    let hidden = Membership {
        delayed: true,
        ..PLAIN
    };
    // B1 on both sides (the same session seen twice): hidden on A, shown on B. B2 hidden on B only.
    let b1 = b.users[&B1].clone();
    a.users.insert(B1, b1);
    a.nicks.insert("bob".into(), B1);
    chan(&mut a, "#x", st(1, 100), &[(A1, OP), (B1, hidden)]);
    chan(&mut b, "#x", st(1, 100), &[(B1, PLAIN), (B2, hidden)]);
    let out = merged(vec![a, b]).state;
    assert_eq!(
        members(&out, "#x"),
        vec![(A1, OP), (B1, PLAIN), (B2, hidden)]
    );
    // On the newer side too.
    let (mut a, mut b) = two_sides();
    chan(&mut a, "#y", st(1, 100), &[(A1, OP)]);
    chan(&mut b, "#y", st(3, 200), &[(B1, OP), (B2, hidden)]);
    let out = merged(vec![a, b]).state;
    assert_eq!(
        members(&out, "#y"),
        vec![(A1, OP), (B1, PLAIN), (B2, hidden)]
    );
}

/// User fields travel with the user record (split-semantics.md §2 "users": the record of the side that has it).
#[test]
fn user_fields_travel_with_the_user() {
    let (mut a, b) = two_sides();
    {
        let u = a.users.get_mut(&A1).expect("A1");
        u.ip = "192.0.2.1".into();
        u.umodes.hidden_host = true;
        u.umodes.tls = true;
        u.oper = global_oper();
        u.silence = vec!["*!*@spam".into()];
    }
    let want = a.users[&A1].clone();
    let out = merged(vec![a, b]).state;
    assert_eq!(out.users[&A1], want);
}

fn gline(mask: &str, lastmod: Stamp, active: bool, expire_ms: u64) -> (String, Gline) {
    let g = rules::make_gline(mask, "spam", expire_ms, 0, active, "op", lastmod).expect("mask");
    (g.key(), g)
}

/// G-lines and jupes are lattices: per key the record with the later `lastmod` (IRCu's `gline_modify`/`jupe_modify`
/// take a burst's G-line only if its lastmod is newer, `gline.c` `ms_gline`), ties to the smaller encoding hash.
#[test]
fn glines_and_jupes_merge_by_lastmod_then_hash() {
    let (mut a, mut b) = two_sides();
    let (k, older) = gline("*@bad.example", st(1, 100), true, 9_000);
    let (_, newer) = gline("*@BAD.example", st(3, 200), false, 9_000);
    a.glines.insert(k.clone(), older);
    b.glines.insert(k.clone(), newer.clone());
    let (k2, only_a) = gline("$Rbot*", st(1, 50), true, 9_000);
    a.glines.insert(k2.clone(), only_a.clone());
    let jupe = |reason: &str, at: Stamp| Jupe {
        server: "old.example".into(),
        reason: reason.into(),
        expire_ms: 9_000,
        lastmod: at,
        active: true,
        set_by: "oper".into(),
    };
    a.jupes
        .insert("old.example".into(), jupe("later", st(1, 300)));
    b.jupes
        .insert("old.example".into(), jupe("earlier", st(3, 200)));
    let out = merged(vec![a.clone(), b.clone()]).state;
    assert_eq!(out.glines[&k], newer, "the later lastmod wins");
    assert_eq!(out.glines[&k2], only_a, "one-sided records are kept");
    assert_eq!(out.jupes["old.example"].reason, "later");
    // Order-free, ties included.
    let swapped = merged(vec![b.clone(), a.clone()]).state;
    assert_eq!(swapped, out);
    let mut tie_a = a.clone();
    let mut tie_b = b;
    let (_, x) = gline("*@bad.example", st(1, 400), true, 1);
    let (_, y) = gline("*@bad.example", st(1, 400), true, 2);
    tie_a.glines.insert(k.clone(), x);
    tie_b.glines.insert(k.clone(), y);
    assert_eq!(
        merged(vec![tie_a.clone(), tie_b.clone()]).state.glines[&k],
        merged(vec![tie_b, tie_a]).state.glines[&k]
    );
}

fn merged_at(sides: Vec<State>, at: Stamp) -> ircu3_core::merge::MergeOutcome {
    let blobs: Vec<SideState> = sides.into_iter().map(|state| SideState { state }).collect();
    merge_sides_at(&blobs, Some(at))
}

/// G-line enforcement at the merge stamp (G-line enforcement; what a server does to a G-lined client a burst brings in): every user
/// an active G-line of the merged state matches is removed, wherever it was set; inactive or expired G-lines and
/// Records past their lifetime go.
#[test]
fn glines_are_enforced_at_the_merge_stamp() {
    let (mut a, b) = two_sides();
    // Set on side A while B (whose bob has host b.host) was away.
    let (k, g) = gline("b@b.host", st(1, 100), true, 5_000);
    a.glines.insert(k.clone(), g);
    chan(&mut a, "#x", st(1, 50), &[(A1, OP)]);
    let mut b = b;
    chan(&mut b, "#x", st(1, 50), &[(B1, PLAIN), (B2, PLAIN)]);
    let out = merged_at(vec![a.clone(), b.clone()], st(1, 1_000));
    assert_eq!(out.glined, BTreeMap::from([(B1, k.clone())]));
    assert!(!out.state.users.contains_key(&B1));
    assert!(!out.state.nicks.contains_key("bob"));
    assert_eq!(members(&out.state, "#x"), vec![(A1, OP), (B2, PLAIN)]);
    // Expired at the merge stamp: nobody removed.
    let late = merged_at(vec![a.clone(), b.clone()], st(1, 5_000));
    assert!(late.glined.is_empty() && late.state.users.contains_key(&B1));
    // Without a stamp (`merge_sides`): no enforcement.
    assert!(merged(vec![a.clone(), b.clone()]).glined.is_empty());
    // A record past its lifetime is dropped.
    let mut short = a.clone();
    short.glines.get_mut(&k).expect("gline").lifetime_ms = 900;
    let out = merged_at(vec![short, b.clone()], st(1, 1_000));
    assert!(out.state.glines.is_empty() && out.glined.is_empty());
    // An IP G-line matches the replicated IP.
    let (mut a, mut b) = two_sides();
    b.users.get_mut(&B2).expect("B2").ip = "198.51.100.9".into();
    let (k, g) = gline("*@198.51.100.0/24", st(1, 100), true, 5_000);
    a.glines.insert(k.clone(), g);
    let out = merged_at(vec![a, b], st(1, 1_000));
    assert_eq!(out.glined, BTreeMap::from([(B2, k)]));
}

/// The merged ban and except lists keep at most `LIST_CEILING` entries, the first in
/// casefolded order, so a union of two full sides stays within the ceiling.
#[test]
fn merged_lists_keep_the_ceiling() {
    let sides = || {
        let (mut a, mut b) = two_sides();
        let ca = chan(&mut a, "#x", st(1, 100), &[(A1, OP)]);
        ca.bans = (0..600)
            .map(|i| ban(&format!("*!*@a{i:04}.example"), 1))
            .collect();
        ca.excepts = ca.bans.clone();
        let cb = chan(&mut b, "#x", st(1, 100), &[(B1, OP)]);
        cb.bans = (0..600)
            .map(|i| ban(&format!("*!*@b{i:04}.example"), 1))
            .collect();
        cb.excepts = cb.bans.clone();
        vec![a, b]
    };
    let out = merged(sides()).state;
    let c = &out.channels["#x"];
    assert_eq!(c.bans.len(), rules::LIST_CEILING);
    assert_eq!(c.excepts.len(), rules::LIST_CEILING);
    // All of a's 600, then b's first 424.
    assert!(c.bans.contains_key("*!*@b0423.example"));
    assert!(!c.bans.contains_key("*!*@b0424.example"));
}
