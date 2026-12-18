//! Channel apply rules (design): hand-computed worked examples, the split
//! takeover chain through the `Log` in both delivery orders, and invariant/convergence properties.
//!
//! Expected values are written out by hand; they are never derived from the code under test.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::apply;
use ircu3_core::event::{ChanFlag, Event, ModeChange, Payload, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::log::Log;
use ircu3_core::netconfig::{self, NetConfig, NetFeatures, NetMember, NetRole};
use ircu3_core::rules;
use ircu3_core::state::{Channel, ChannelModes, ListEntry, Membership, State, Topic};
use proptest::prelude::*;

// ---- Fixtures ----

const OA: OriginId = OriginId {
    server: ServerId(1),
    incarnation: Incarnation(1),
};
const OB: OriginId = OriginId {
    server: ServerId(3),
    incarnation: Incarnation(1),
};

const ALICE: SessionId = SessionId(0xa11c_e000_0000_0000_0000_0000_0000_0001);
const BOB: SessionId = SessionId(0xb0b0_0000_0000_0000_0000_0000_0000_0002);
const CAROL: SessionId = SessionId(0xca70_1000_0000_0000_0000_0000_0000_0003);
const DAVE: SessionId = SessionId(0xdae0_0000_0000_0000_0000_0000_0000_0004);
const FRIEND: SessionId = SessionId(0xf71e_0000_0000_0000_0000_0000_0000_0005);
const VICTIM: SessionId = SessionId(0x0f1c_0000_0000_0000_0000_0000_0000_0006);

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

fn stamp(o: OriginId, wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: o.server,
        incarnation: o.incarnation,
    }
}

/// `Event.session` per the design: users' own events and variants 8-15 carry the actor.
fn actor(p: &Payload) -> Option<SessionId> {
    match p {
        Payload::UserConnect { session, .. }
        | Payload::NickChange { session, .. }
        | Payload::UserQuit { session, .. }
        | Payload::UserRegister { session, .. }
        | Payload::ChannelJoin { session, .. }
        | Payload::ChannelPart { session, .. }
        | Payload::ChannelKick { session, .. }
        | Payload::ChannelMode { session, .. }
        | Payload::ChannelTopic { session, .. }
        | Payload::ChannelInvite { session, .. }
        | Payload::UserAway { session, .. }
        | Payload::UserMode { session, .. }
        | Payload::UserIntroduce { session, .. }
        | Payload::OperMode { session, .. }
        | Payload::ChannelReveal { session, .. } => Some(*session),
        _ => None,
    }
}

/// Per-origin sequenced history. Tests push events in stamp order, so `run` is the total order.
#[derive(Default)]
struct Hist {
    seqs: BTreeMap<OriginId, u64>,
    events: Vec<Event>,
}

/// Secret key of the network admin of [`Hist::v3_with_exceptions`].
const ADMIN: [u8; 32] = [7; 32];

/// Config `version` of the network of OA's and OB's servers, `+e` on or off, signed by [`ADMIN`].
fn feature_config(version: u64, ban_exceptions: bool) -> Payload {
    let member = |id: u32| NetMember {
        id: ServerId(id),
        name: format!("s{id}"),
        role: NetRole::Hub,
        votes: 1,
        address: Some(format!("s{id}:7000")),
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        client_address: None,
    };
    let config = NetConfig {
        version,
        name: "net".into(),
        admin_key: netconfig::public_key(&ADMIN),
        members: vec![member(1), member(3)],
        links: vec![],
        features: NetFeatures {
            ban_exceptions,
            ..NetFeatures::default()
        },
        limits: Default::default(),
        quorum: Default::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: ircu3_core::oper::default_oper_classes(),
        p10: None,
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    };
    Payload::NetworkConfig {
        signature: config.sign(&ADMIN),
        config,
        votes: 2,
    }
}

impl Hist {
    /// A history that starts with a network config (OA wall 2) that enables ban exceptions.
    fn with_exceptions() -> Hist {
        let mut h = Hist::default();
        h.at(OA, 2, feature_config(1, true));
        h
    }

    fn at(&mut self, o: OriginId, wall: u64, payload: Payload) -> &mut Hist {
        let seq = self.seqs.entry(o).or_insert(0);
        *seq += 1;
        self.events.push(Event {
            origin: o,
            seq: *seq,
            stamp: stamp(o, wall),
            session: actor(&payload).map(|s| (s, Generation(0))),
            payload,
        });
        self
    }

    fn run(&self) -> State {
        let mut st = State::genesis(Some(netconfig::public_key(&ADMIN)));
        for e in &self.events {
            apply(&mut st, e);
        }
        st
    }
}

/// ident = first letter of the nick, host = `<nick>.example`.
fn connect(s: SessionId, nick: &str) -> Payload {
    connect_host(s, nick, &format!("{nick}.example"))
}

fn connect_host(s: SessionId, nick: &str, host: &str) -> Payload {
    Payload::UserConnect {
        session: s,
        nick: nick.into(),
        ident: nick[..1].into(),
        host: host.into(),
    }
}

fn join(s: SessionId, ch: &str) -> Payload {
    Payload::ChannelJoin {
        session: s,
        channel: ch.into(),
        key: None,
    }
}

fn join_key(s: SessionId, ch: &str, key: &str) -> Payload {
    Payload::ChannelJoin {
        session: s,
        channel: ch.into(),
        key: Some(key.into()),
    }
}

fn part(s: SessionId, ch: &str) -> Payload {
    Payload::ChannelPart {
        session: s,
        channel: ch.into(),
        reason: "bye".into(),
    }
}

fn kick(s: SessionId, ch: &str, target: SessionId) -> Payload {
    Payload::ChannelKick {
        session: s,
        channel: ch.into(),
        target,
        reason: "out".into(),
    }
}

fn mode(s: SessionId, ch: &str, changes: Vec<ModeChange>) -> Payload {
    Payload::ChannelMode {
        session: s,
        channel: ch.into(),
        changes,
    }
}

fn topic(s: SessionId, ch: &str, text: &str) -> Payload {
    Payload::ChannelTopic {
        session: s,
        channel: ch.into(),
        text: text.into(),
    }
}

fn invite(s: SessionId, ch: &str, target: SessionId) -> Payload {
    Payload::ChannelInvite {
        session: s,
        channel: ch.into(),
        target,
    }
}

fn quit(s: SessionId) -> Payload {
    Payload::UserQuit {
        session: s,
        reason: "bye".into(),
    }
}

fn flag(flag: ChanFlag, on: bool) -> ModeChange {
    ModeChange::Flag { flag, on }
}

fn op(target: SessionId, on: bool) -> ModeChange {
    ModeChange::Op { target, on }
}

fn voice(target: SessionId, on: bool) -> ModeChange {
    ModeChange::Voice { target, on }
}

fn ban(mask: &str, on: bool) -> ModeChange {
    ModeChange::Ban {
        mask: mask.into(),
        on,
    }
}

fn except(mask: &str, on: bool) -> ModeChange {
    ModeChange::Except {
        mask: mask.into(),
        on,
    }
}

fn members(pairs: &[(SessionId, Membership)]) -> BTreeMap<SessionId, Membership> {
    pairs.iter().copied().collect()
}

fn chans(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

fn user_chans(st: &State, s: SessionId) -> BTreeSet<String> {
    st.users.get(&s).expect("user exists").channels.clone()
}

fn chan<'a>(st: &'a State, key: &str) -> &'a Channel {
    st.channels.get(key).expect("channel exists")
}

/// Alice (OA) and Bob (OB) connected.
fn alice_bob() -> Hist {
    alice_bob_on(Hist::default())
}

/// [`alice_bob`] on a network with ban exceptions enabled.
fn alice_bob_with_exceptions() -> Hist {
    alice_bob_on(Hist::with_exceptions())
}

fn alice_bob_on(mut h: Hist) -> Hist {
    h.at(OA, 10, connect(ALICE, "alice"))
        .at(OB, 11, connect(BOB, "bob"));
    h
}

/// `alice_bob` plus Alice creating `#c` at OA wall 20 and Bob joining at OB wall 21.
fn alice_op_bob_member() -> Hist {
    let mut h = alice_bob();
    h.at(OA, 20, join(ALICE, "#c")).at(OB, 21, join(BOB, "#c"));
    h
}

// ---- Join / create / part ----

#[test]
fn create_gives_op_and_no_modes() {
    let mut h = alice_bob();
    h.at(OA, 20, join(ALICE, "#Chan"));
    let st = h.run();
    assert_eq!(
        st.channels,
        BTreeMap::from([(
            "#chan".to_owned(),
            Channel {
                name: "#Chan".into(),
                created: stamp(OA, 20),
                members: members(&[(ALICE, OP)]),
                modes: ChannelModes {
                    invite_only: false,
                    moderated: false,
                    no_external: false,
                    topic_ops: false,
                    secret: false,
                    private: false,
                    key: None,
                    limit: None,
                    ..Default::default()
                },
                topic: None,
                bans: BTreeMap::new(),
                excepts: BTreeMap::new(),
                invites: BTreeSet::new(),
            }
        )])
    );
    assert_eq!(user_chans(&st, ALICE), chans(&["#chan"]));
    assert_eq!(user_chans(&st, BOB), chans(&[]));
}

#[test]
fn second_join_gets_no_op_and_uses_folded_name() {
    let mut h = alice_bob();
    h.at(OA, 20, join(ALICE, "#Chan[1]"))
        .at(OB, 21, join(BOB, "#CHAN{1}"));
    let st = h.run();
    let c = chan(&st, "#chan{1}");
    assert_eq!(c.name, "#Chan[1]");
    assert_eq!(c.members, members(&[(ALICE, OP), (BOB, PLAIN)]));
    assert_eq!(user_chans(&st, BOB), chans(&["#chan{1}"]));
}

#[test]
fn join_twice_is_ignored() {
    let mut h = alice_op_bob_member();
    h.at(OA, 30, join(ALICE, "#c")).at(OB, 31, join(BOB, "#C"));
    let st = h.run();
    assert_eq!(
        chan(&st, "#c").members,
        members(&[(ALICE, OP), (BOB, PLAIN)])
    );
}

#[test]
fn join_ignored_for_absent_user_or_invalid_name() {
    let mut h = alice_bob();
    h.at(OA, 20, join(CAROL, "#c"))
        .at(OA, 21, join(ALICE, "nohash"))
        .at(OA, 22, join(ALICE, "#a\tb"))
        .at(OA, 23, join(ALICE, "#a b"))
        .at(OA, 24, join(ALICE, "#a,b"));
    let st = h.run();
    assert!(st.channels.is_empty());
    assert_eq!(user_chans(&st, ALICE), chans(&[]));
}

#[test]
fn last_part_deletes_channel() {
    let mut h = alice_op_bob_member();
    h.at(OA, 30, part(ALICE, "#C"));
    let st = h.run();
    assert_eq!(chan(&st, "#c").members, members(&[(BOB, PLAIN)]));
    assert_eq!(user_chans(&st, ALICE), chans(&[]));
    h.at(OB, 31, part(BOB, "#c"));
    let st = h.run();
    assert!(st.channels.is_empty());
    assert_eq!(user_chans(&st, BOB), chans(&[]));
}

#[test]
fn rejoin_after_channel_deleted_recreates_with_op() {
    let mut h = alice_op_bob_member();
    h.at(OA, 30, part(ALICE, "#c"))
        .at(OB, 31, part(BOB, "#c"))
        .at(OB, 32, join(BOB, "#c"));
    let st = h.run();
    let c = chan(&st, "#c");
    assert_eq!(c.created, stamp(OB, 32));
    assert_eq!(c.members, members(&[(BOB, OP)]));
}

#[test]
fn part_by_non_member_is_ignored() {
    let mut h = alice_bob();
    h.at(OA, 20, join(ALICE, "#c"))
        .at(OB, 21, part(BOB, "#c"))
        .at(OB, 22, part(BOB, "#nochan"));
    let st = h.run();
    assert_eq!(chan(&st, "#c").members, members(&[(ALICE, OP)]));
}

// ---- Kick ----

#[test]
fn non_op_kick_is_void() {
    let mut h = alice_op_bob_member();
    h.at(OB, 30, kick(BOB, "#c", ALICE));
    let st = h.run();
    assert_eq!(
        chan(&st, "#c").members,
        members(&[(ALICE, OP), (BOB, PLAIN)])
    );
}

#[test]
fn op_kick_removes_target_like_part() {
    let mut h = alice_op_bob_member();
    h.at(OA, 30, kick(ALICE, "#c", BOB));
    let st = h.run();
    assert_eq!(chan(&st, "#c").members, members(&[(ALICE, OP)]));
    assert_eq!(user_chans(&st, BOB), chans(&[]));
    // Kicking oneself as the last member deletes the channel.
    h.at(OA, 31, kick(ALICE, "#c", ALICE));
    let st = h.run();
    assert!(st.channels.is_empty());
    assert_eq!(user_chans(&st, ALICE), chans(&[]));
}

#[test]
fn kick_of_non_member_or_by_non_member_is_ignored() {
    let mut h = alice_bob();
    h.at(OA, 20, join(ALICE, "#c"))
        .at(OA, 21, kick(ALICE, "#c", BOB))
        .at(OB, 22, kick(BOB, "#c", ALICE));
    let st = h.run();
    assert_eq!(chan(&st, "#c").members, members(&[(ALICE, OP)]));
}

// ---- Topic ----

#[test]
fn non_op_topic_is_void_under_plus_t() {
    let mut h = alice_op_bob_member();
    h.at(
        OA,
        29,
        mode(ALICE, "#c", vec![flag(ChanFlag::TopicOps, true)]),
    )
    .at(OB, 30, topic(BOB, "#c", "mine"));
    assert_eq!(chan(&h.run(), "#c").topic, None);
}

#[test]
fn topic_without_plus_t_any_member_may_set_and_empty_clears() {
    let mut h = alice_op_bob_member();
    h.at(
        OA,
        30,
        mode(ALICE, "#c", vec![flag(ChanFlag::TopicOps, false)]),
    )
    .at(OB, 31, topic(BOB, "#c", "bob's"));
    assert_eq!(
        chan(&h.run(), "#c").topic,
        Some(Topic {
            text: "bob's".into(),
            set_by: "bob!b@bob.example".into(),
            set_at: stamp(OB, 31),
        })
    );
    h.at(OB, 32, topic(BOB, "#c", ""));
    assert_eq!(chan(&h.run(), "#c").topic, None);
}

#[test]
fn topic_needs_send_rights_even_without_plus_t() {
    // IRCu `m_topic`: a member who cannot send (+m without voice/op, or banned) cannot set the topic.
    let mut h = alice_op_bob_member();
    h.at(
        OA,
        30,
        mode(ALICE, "#c", vec![flag(ChanFlag::Moderated, true)]),
    )
    .at(OB, 31, topic(BOB, "#c", "moderated"));
    assert_eq!(chan(&h.run(), "#c").topic, None);
    // Voice may speak, so may set it.
    h.at(OA, 32, mode(ALICE, "#c", vec![voice(BOB, true)]))
        .at(OB, 33, topic(BOB, "#c", "voiced"));
    assert_eq!(
        chan(&h.run(), "#c").topic.as_ref().map(|t| t.text.as_str()),
        Some("voiced")
    );
    // Banned, without voice and without +m: still refused.
    h.at(
        OA,
        34,
        mode(
            ALICE,
            "#c",
            vec![
                voice(BOB, false),
                flag(ChanFlag::Moderated, false),
                ban("bob!*@*", true),
            ],
        ),
    )
    .at(OB, 35, topic(BOB, "#c", "banned"));
    assert_eq!(
        chan(&h.run(), "#c").topic.as_ref().map(|t| t.text.as_str()),
        Some("voiced")
    );
    // An op may always set it, banned or not.
    h.at(OA, 36, mode(ALICE, "#c", vec![ban("alice!*@*", true)]))
        .at(OA, 37, topic(ALICE, "#c", "op"));
    assert_eq!(
        chan(&h.run(), "#c").topic.as_ref().map(|t| t.text.as_str()),
        Some("op")
    );
}

#[test]
fn topic_by_non_member_is_ignored() {
    let mut h = alice_bob();
    h.at(OA, 20, join(ALICE, "#c"))
        .at(
            OA,
            21,
            mode(ALICE, "#c", vec![flag(ChanFlag::TopicOps, false)]),
        )
        .at(OB, 22, topic(BOB, "#c", "outsider"));
    assert_eq!(chan(&h.run(), "#c").topic, None);
}

#[test]
fn topic_last_writer_wins() {
    let mut h = alice_op_bob_member();
    h.at(OA, 30, mode(ALICE, "#c", vec![op(BOB, true)]))
        .at(OB, 31, topic(BOB, "#c", "first"))
        .at(OA, 32, topic(ALICE, "#c", "second"));
    assert_eq!(
        chan(&h.run(), "#c").topic,
        Some(Topic {
            text: "second".into(),
            set_by: "alice!a@alice.example".into(),
            set_at: stamp(OA, 32),
        })
    );
}

// ---- Modes ----

#[test]
fn non_op_mode_is_void_as_a_whole() {
    let mut h = alice_op_bob_member();
    h.at(
        OB,
        30,
        mode(
            BOB,
            "#c",
            vec![
                op(BOB, true),
                ModeChange::Key(Some("k".into())),
                flag(ChanFlag::Secret, true),
            ],
        ),
    );
    let st = h.run();
    let c = chan(&st, "#c");
    assert_eq!(c.members, members(&[(ALICE, OP), (BOB, PLAIN)]));
    assert_eq!(c.modes, rules::DEFAULT_CHANNEL_MODES);
}

#[test]
fn mode_op_check_is_once_at_start() {
    // Alice ops Bob, then de-ops herself, then sets +k: the check is made once, before any change,
    // so every change applies even after she lost op mid-event.
    let mut h = alice_op_bob_member();
    h.at(
        OA,
        30,
        mode(
            ALICE,
            "#c",
            vec![
                op(BOB, true),
                op(ALICE, false),
                ModeChange::Key(Some("k".into())),
            ],
        ),
    );
    let st = h.run();
    let c = chan(&st, "#c");
    assert_eq!(c.members, members(&[(ALICE, PLAIN), (BOB, OP)]));
    assert_eq!(c.modes.key, Some("k".into()));
    // Bob, opped inside that event, can act in the next one; Alice cannot.
    h.at(
        OA,
        31,
        mode(ALICE, "#c", vec![flag(ChanFlag::Moderated, true)]),
    )
    .at(
        OB,
        32,
        mode(BOB, "#c", vec![flag(ChanFlag::InviteOnly, true)]),
    );
    let c = h.run().channels.remove("#c").expect("channel");
    assert!(!c.modes.moderated);
    assert!(c.modes.invite_only);
}

#[test]
fn mode_on_absent_channel_or_by_non_member_is_ignored() {
    let mut h = alice_bob();
    h.at(
        OA,
        20,
        mode(ALICE, "#none", vec![flag(ChanFlag::Secret, true)]),
    )
    .at(OA, 21, join(ALICE, "#c"))
    .at(OB, 22, mode(BOB, "#c", vec![flag(ChanFlag::Secret, true)]));
    let st = h.run();
    assert_eq!(st.channels.len(), 1);
    assert_eq!(chan(&st, "#c").modes, rules::DEFAULT_CHANNEL_MODES);
}

#[test]
fn op_and_voice_only_on_members() {
    let mut h = alice_bob();
    h.at(OA, 20, join(ALICE, "#c")).at(
        OA,
        21,
        mode(
            ALICE,
            "#c",
            vec![
                op(BOB, true),
                ModeChange::Voice {
                    target: BOB,
                    on: true,
                },
                ModeChange::Voice {
                    target: ALICE,
                    on: true,
                },
            ],
        ),
    );
    let st = h.run();
    assert_eq!(
        chan(&st, "#c").members,
        members(&[(
            ALICE,
            Membership {
                op: true,
                voice: true,
                delayed: false,
            }
        )])
    );
}

#[test]
fn every_flag_toggles_and_modes_last_writer_wins() {
    let mut h = alice_op_bob_member();
    h.at(OA, 30, mode(ALICE, "#c", vec![op(BOB, true)])).at(
        OA,
        31,
        mode(
            ALICE,
            "#c",
            vec![
                flag(ChanFlag::InviteOnly, true),
                flag(ChanFlag::Moderated, true),
                flag(ChanFlag::NoExternal, false),
                flag(ChanFlag::TopicOps, false),
                flag(ChanFlag::Private, true),
                ModeChange::Key(Some("one".into())),
                ModeChange::Limit(Some(10)),
            ],
        ),
    );
    assert_eq!(
        chan(&h.run(), "#c").modes,
        ChannelModes {
            invite_only: true,
            moderated: true,
            no_external: false,
            topic_ops: false,
            secret: false,
            private: true,
            key: Some("one".into()),
            limit: Some(10),
            ..Default::default()
        }
    );
    h.at(
        OB,
        32,
        mode(
            BOB,
            "#c",
            vec![
                flag(ChanFlag::InviteOnly, false),
                ModeChange::Key(Some("two".into())),
                ModeChange::Limit(None),
            ],
        ),
    );
    assert_eq!(
        chan(&h.run(), "#c").modes,
        ChannelModes {
            invite_only: false,
            moderated: true,
            no_external: false,
            topic_ops: false,
            secret: false,
            private: true,
            key: Some("two".into()),
            limit: None,
            ..Default::default()
        }
    );
    h.at(OA, 33, mode(ALICE, "#c", vec![ModeChange::Key(None)]));
    assert_eq!(chan(&h.run(), "#c").modes.key, None);
}

#[test]
fn secret_and_private_are_mutually_exclusive() {
    let mut h = alice_bob();
    h.at(OA, 20, join(ALICE, "#c")).at(
        OA,
        21,
        mode(ALICE, "#c", vec![flag(ChanFlag::Secret, true)]),
    );
    let m = chan(&h.run(), "#c").modes.clone();
    assert!(m.secret && !m.private);
    h.at(
        OA,
        22,
        mode(ALICE, "#c", vec![flag(ChanFlag::Private, true)]),
    );
    let m = chan(&h.run(), "#c").modes.clone();
    assert!(!m.secret && m.private);
    h.at(
        OA,
        23,
        mode(
            ALICE,
            "#c",
            vec![flag(ChanFlag::Secret, true), flag(ChanFlag::Secret, false)],
        ),
    );
    let m = chan(&h.run(), "#c").modes.clone();
    assert!(!m.secret && !m.private);
}

#[test]
fn limit_zero_is_ignored() {
    let mut h = alice_bob();
    h.at(OA, 20, join(ALICE, "#c")).at(
        OA,
        21,
        mode(
            ALICE,
            "#c",
            vec![ModeChange::Limit(Some(5)), ModeChange::Limit(Some(0))],
        ),
    );
    assert_eq!(chan(&h.run(), "#c").modes.limit, Some(5));
}

#[test]
fn ban_list_folds_keys_caps_at_the_ceiling_and_removes_by_folded_mask() {
    let mut h = alice_bob_with_exceptions();
    h.at(OA, 20, join(ALICE, "#c"));
    let many: Vec<ModeChange> = (0..=rules::LIST_CEILING)
        .map(|i| ban(&format!("n{i}!*@*"), true))
        .collect();
    h.at(OA, 21, mode(ALICE, "#c", many));
    let c = chan(&h.run(), "#c").clone();
    assert_eq!(c.bans.len(), rules::LIST_CEILING);
    assert!(c.bans.contains_key("n999!*@*"));
    assert!(!c.bans.contains_key("n1024!*@*"));
    // Excepts have their own ceiling.
    let many: Vec<ModeChange> = (0..=rules::LIST_CEILING)
        .map(|i| except(&format!("e{i}!*@*"), true))
        .collect();
    h.at(OA, 22, mode(ALICE, "#c", many));
    assert_eq!(chan(&h.run(), "#c").excepts.len(), rules::LIST_CEILING);
    // A full list still lets a removal through, then a new entry fits.
    h.at(
        OA,
        23,
        mode(
            ALICE,
            "#c",
            vec![ban("N0!*@*", false), ban("New!*@*", true)],
        ),
    );
    let c = chan(&h.run(), "#c").clone();
    assert_eq!(c.bans.len(), rules::LIST_CEILING);
    assert!(!c.bans.contains_key("n0!*@*"));
    assert_eq!(
        c.bans.get("new!*@*"),
        Some(&ListEntry {
            mask: "New!*@*".into(),
            set_by: "alice".into(),
            set_at: stamp(OA, 23),
        })
    );
    // A folded duplicate does not replace the existing entry.
    h.at(OA, 24, mode(ALICE, "#c", vec![ban("NEW!*@*", true)]));
    assert_eq!(
        chan(&h.run(), "#c")
            .bans
            .get("new!*@*")
            .map(|e| e.mask.clone()),
        Some("New!*@*".to_owned())
    );
}

// ---- Join restrictions ----

/// Alice creates `#c` at OA 20 and sets `changes` at OA 21; Dave (host bad.example) connects.
fn restricted(changes: Vec<ModeChange>) -> Hist {
    restricted_on(alice_bob(), changes)
}

fn restricted_on(mut h: Hist, changes: Vec<ModeChange>) -> Hist {
    h.at(OA, 12, connect_host(DAVE, "dave", "bad.example"))
        .at(OA, 20, join(ALICE, "#c"))
        .at(OA, 21, mode(ALICE, "#c", changes));
    h
}

fn is_member(st: &State, key: &str, s: SessionId) -> bool {
    st.channels
        .get(key)
        .is_some_and(|c| c.members.contains_key(&s))
        && st.users.get(&s).is_some_and(|u| u.channels.contains(key))
}

#[test]
fn ban_blocks_join() {
    let mut h = restricted(vec![ban("*!*@BAD.example", true)]);
    h.at(OA, 30, join(DAVE, "#c")).at(OB, 31, join(BOB, "#c"));
    let st = h.run();
    assert!(!is_member(&st, "#c", DAVE));
    assert!(is_member(&st, "#c", BOB));
    assert_eq!(user_chans(&st, DAVE), chans(&[]));
}

#[test]
fn except_overrides_ban() {
    let mut h = restricted_on(
        alice_bob_with_exceptions(),
        vec![ban("*!*@*.example", true), except("dave!*@*", true)],
    );
    h.at(OA, 30, join(DAVE, "#c")).at(OB, 31, join(BOB, "#c"));
    let st = h.run();
    assert!(is_member(&st, "#c", DAVE));
    assert!(!is_member(&st, "#c", BOB));
}

#[test]
fn excepts_are_ignored_without_the_feature() {
    // No network config at all: `+e` is not stored and exempts nobody.
    let mut h = restricted(vec![ban("*!*@*.example", true), except("dave!*@*", true)]);
    h.at(OA, 30, join(DAVE, "#c"));
    let st = h.run();
    assert!(chan(&st, "#c").excepts.is_empty());
    assert_eq!(chan(&st, "#c").bans.len(), 1);
    assert!(!is_member(&st, "#c", DAVE));
    // A network config with the feature off (the default) is the same.
    let mut h = alice_bob_on({
        let mut h = Hist::default();
        h.at(OA, 2, feature_config(1, false));
        h
    });
    h.at(OA, 12, connect_host(DAVE, "dave", "bad.example"))
        .at(OA, 20, join(ALICE, "#c"))
        .at(
            OA,
            21,
            mode(
                ALICE,
                "#c",
                vec![ban("*!*@*.example", true), except("dave!*@*", true)],
            ),
        )
        .at(OA, 30, join(DAVE, "#c"));
    let st = h.run();
    assert!(chan(&st, "#c").excepts.is_empty());
    assert!(!is_member(&st, "#c", DAVE));
}

#[test]
fn turning_exceptions_off_keeps_entries_but_ignores_them() {
    let mut h = restricted_on(
        alice_bob_with_exceptions(),
        vec![ban("*!*@*.example", true), except("dave!*@*", true)],
    );
    // Config v2 turns the feature off: the entry stays, exempts nobody, and `-e`/`+e` are ignored.
    h.at(OA, 22, feature_config(2, false)).at(
        OA,
        23,
        mode(
            ALICE,
            "#c",
            vec![except("dave!*@*", false), except("bob!*@*", true)],
        ),
    );
    h.at(OA, 30, join(DAVE, "#c"));
    let st = h.run();
    let keys: Vec<&String> = chan(&st, "#c").excepts.keys().collect();
    assert_eq!(keys, ["dave!*@*"]);
    assert!(!is_member(&st, "#c", DAVE));
    // Config v3 turns it back on: the kept entry exempts Dave again.
    h.at(OA, 31, feature_config(3, true))
        .at(OA, 32, join(DAVE, "#c"));
    assert!(is_member(&h.run(), "#c", DAVE));
}

#[test]
fn invite_bypasses_ban_and_is_consumed() {
    let mut h = restricted(vec![ban("*!*@bad.example", true)]);
    h.at(OA, 30, invite(ALICE, "#c", DAVE));
    assert_eq!(chan(&h.run(), "#c").invites, BTreeSet::from([DAVE]));
    h.at(OA, 31, join(DAVE, "#c"));
    let st = h.run();
    assert!(is_member(&st, "#c", DAVE));
    assert!(chan(&st, "#c").invites.is_empty());
    // Consumed: after leaving, the ban applies again.
    h.at(OA, 32, part(DAVE, "#c")).at(OA, 33, join(DAVE, "#c"));
    assert!(!is_member(&h.run(), "#c", DAVE));
}

#[test]
fn invite_only_blocks_and_invite_bypasses() {
    let mut h = restricted(vec![flag(ChanFlag::InviteOnly, true)]);
    h.at(OB, 30, join(BOB, "#c"));
    assert!(!is_member(&h.run(), "#c", BOB));
    h.at(OA, 31, invite(ALICE, "#c", BOB))
        .at(OB, 32, join(BOB, "#c"));
    let st = h.run();
    assert!(is_member(&st, "#c", BOB));
    assert!(chan(&st, "#c").invites.is_empty());
}

#[test]
fn limit_blocks_and_invite_bypasses() {
    let mut h = restricted(vec![ModeChange::Limit(Some(2))]);
    h.at(OB, 30, join(BOB, "#c")).at(OA, 31, join(DAVE, "#c"));
    let st = h.run();
    assert!(is_member(&st, "#c", BOB));
    assert!(!is_member(&st, "#c", DAVE));
    h.at(OA, 32, invite(ALICE, "#c", DAVE))
        .at(OA, 33, join(DAVE, "#c"));
    let st = h.run();
    assert!(is_member(&st, "#c", DAVE));
    assert_eq!(chan(&st, "#c").members.len(), 3);
}

#[test]
fn key_mismatch_blocks_and_invite_bypasses() {
    let mut h = restricted(vec![ModeChange::Key(Some("Sekrit".into()))]);
    h.at(OB, 30, join(BOB, "#c"))
        .at(OB, 31, join_key(BOB, "#c", "sekrit"))
        .at(OA, 32, join_key(DAVE, "#c", "Sekrit"));
    let st = h.run();
    assert!(!is_member(&st, "#c", BOB));
    assert!(is_member(&st, "#c", DAVE));
    h.at(OA, 33, invite(ALICE, "#c", BOB))
        .at(OB, 34, join(BOB, "#c"));
    assert!(is_member(&h.run(), "#c", BOB));
}

#[test]
fn invite_rules() {
    let mut h = restricted(vec![flag(ChanFlag::InviteOnly, true)]);
    h.at(OA, 22, invite(ALICE, "#c", BOB));
    h.at(OB, 23, join(BOB, "#c"));
    // Bob (member, not op) may not invite under +i; outsider Carol may not invite at all;
    // absent targets and members are not invited.
    h.at(OA, 24, connect(CAROL, "carol"))
        .at(OB, 25, invite(BOB, "#c", DAVE))
        .at(OA, 26, invite(CAROL, "#c", DAVE))
        .at(OA, 27, invite(ALICE, "#c", FRIEND))
        .at(OA, 28, invite(ALICE, "#c", BOB));
    assert!(chan(&h.run(), "#c").invites.is_empty());
    // Without +i still only ops may invite (IRCu `m_invite`).
    h.at(
        OA,
        29,
        mode(ALICE, "#c", vec![flag(ChanFlag::InviteOnly, false)]),
    )
    .at(OB, 30, invite(BOB, "#c", DAVE));
    assert!(chan(&h.run(), "#c").invites.is_empty());
    h.at(OA, 31, invite(ALICE, "#c", DAVE));
    assert_eq!(chan(&h.run(), "#c").invites, BTreeSet::from([DAVE]));
}

/// ircu2 `mode_parse` (`channel.c`, `MODE_PARSE_SET`): taking `+i` off calls `mode_invite_clear`. A `-i` on a
/// channel that is not `+i` changes nothing, and invites made then survive.
#[test]
fn invite_only_off_clears_invites() {
    let mut h = restricted(vec![flag(ChanFlag::InviteOnly, true)]);
    h.at(OA, 22, invite(ALICE, "#c", BOB))
        .at(OA, 23, invite(ALICE, "#c", DAVE));
    assert_eq!(chan(&h.run(), "#c").invites, BTreeSet::from([BOB, DAVE]));
    h.at(
        OA,
        24,
        mode(ALICE, "#c", vec![flag(ChanFlag::InviteOnly, false)]),
    );
    assert!(chan(&h.run(), "#c").invites.is_empty());
    h.at(OA, 25, invite(ALICE, "#c", BOB)).at(
        OA,
        26,
        mode(ALICE, "#c", vec![flag(ChanFlag::InviteOnly, false)]),
    );
    assert_eq!(chan(&h.run(), "#c").invites, BTreeSet::from([BOB]));
}

#[test]
fn nick_change_does_not_re_evaluate_bans() {
    let mut h = alice_op_bob_member();
    h.at(OA, 30, mode(ALICE, "#c", vec![ban("evil!*@*", true)]))
        .at(
            OB,
            31,
            Payload::NickChange {
                session: BOB,
                nick: "evil".into(),
            },
        );
    assert!(is_member(&h.run(), "#c", BOB));
}

// ---- Removal ----

#[test]
fn quit_removes_memberships_and_deletes_empty_channels() {
    let mut h = alice_op_bob_member();
    h.at(OB, 30, join(BOB, "#solo")).at(OB, 31, quit(BOB));
    let st = h.run();
    assert!(!st.users.contains_key(&BOB));
    assert_eq!(
        st.channels.keys().cloned().collect::<Vec<_>>(),
        vec!["#c".to_owned()]
    );
    assert_eq!(chan(&st, "#c").members, members(&[(ALICE, OP)]));
}

#[test]
fn server_restarted_removes_memberships_and_deletes_empty_channels() {
    let mut h = alice_op_bob_member();
    h.at(OB, 30, join(BOB, "#solo")).at(
        OA,
        31,
        Payload::ServerRestarted {
            server: ServerId(3),
            old_incarnation: Incarnation(1),
        },
    );
    let st = h.run();
    assert!(!st.users.contains_key(&BOB));
    assert_eq!(st.nicks.get("bob"), None);
    assert_eq!(
        st.channels.keys().cloned().collect::<Vec<_>>(),
        vec!["#c".to_owned()]
    );
    assert_eq!(chan(&st, "#c").members, members(&[(ALICE, OP)]));
}

// ---- Away / register ----

#[test]
fn away_sets_and_clears() {
    let mut h = alice_bob();
    h.at(
        OA,
        20,
        Payload::UserAway {
            session: ALICE,
            message: Some("lunch".into()),
        },
    )
    .at(
        OA,
        21,
        Payload::UserAway {
            session: CAROL,
            message: Some("ghost".into()),
        },
    );
    let st = h.run();
    assert_eq!(
        st.users.get(&ALICE).and_then(|u| u.away.clone()),
        Some("lunch".into())
    );
    assert!(!st.users.contains_key(&CAROL));
    h.at(
        OA,
        22,
        Payload::UserAway {
            session: ALICE,
            message: None,
        },
    );
    assert_eq!(h.run().users.get(&ALICE).and_then(|u| u.away.clone()), None);
}

fn register(s: SessionId, nick: &str, account: Option<&str>) -> Payload {
    Payload::UserRegister {
        session: s,
        nick: nick.into(),
        ident: "r".into(),
        host: "reg.example".into(),
        realname: format!("Real {nick}"),
        account: account.map(str::to_owned),
        invisible: false,
    }
}

fn invisible(s: SessionId, on: bool) -> Payload {
    Payload::UserMode {
        session: s,
        changes: vec![UserModeChange::Invisible { on }],
    }
}

#[test]
fn user_mode_i_is_replicated_state() {
    let mut h = alice_bob();
    let mut reg = register(CAROL, "carol", None);
    if let Payload::UserRegister { invisible, .. } = &mut reg {
        *invisible = true;
    }
    h.at(OB, 20, reg);
    let st = h.run();
    assert!(
        st.users[&CAROL].invisible,
        "USER mode bit 8 at registration"
    );
    assert!(!st.users[&ALICE].invisible);
    h.at(OA, 21, invisible(ALICE, true))
        .at(OB, 22, invisible(CAROL, false));
    let st = h.run();
    assert!(st.users[&ALICE].invisible);
    assert!(!st.users[&CAROL].invisible);
    // Changes apply in order: the last one wins.
    h.at(
        OA,
        23,
        Payload::UserMode {
            session: ALICE,
            changes: vec![
                UserModeChange::Invisible { on: false },
                UserModeChange::Invisible { on: true },
                UserModeChange::Invisible { on: false },
            ],
        },
    );
    assert!(!h.run().users[&ALICE].invisible);
    // An unknown user changes nothing.
    let before = h.run();
    h.at(OA, 24, invisible(DAVE, true));
    assert_eq!(h.run(), before);
}

#[test]
fn user_mode_respects_the_generation_fence() {
    // An event of an older generation of the session is fenced off.
    let mut st = alice_bob().run();
    st.users.get_mut(&ALICE).expect("alice").generation = Generation(1);
    let old = Event {
        origin: OA,
        seq: 99,
        stamp: stamp(OA, 30),
        session: Some((ALICE, Generation(0))),
        payload: invisible(ALICE, true),
    };
    apply(&mut st, &old);
    assert!(!st.users[&ALICE].invisible);
}

#[test]
fn register_creates_user_with_realname_account_and_guest_rules() {
    let mut h = alice_bob();
    h.at(OB, 20, register(CAROL, "Carol", Some("acct")))
        .at(OB, 21, register(DAVE, "ALICE", None))
        .at(OB, 22, register(CAROL, "again", None));
    let st = h.run();
    let carol = st.users.get(&CAROL).expect("carol");
    assert_eq!(
        (
            carol.nick.as_str(),
            carol.ident.as_str(),
            carol.host.as_str(),
            carol.realname.as_str(),
            carol.account.as_deref(),
            carol.owner,
            carol.generation,
        ),
        (
            "Carol",
            "r",
            "reg.example",
            "Real Carol",
            Some("acct"),
            OB,
            Generation(0)
        )
    );
    // Dave lost "alice": the guest form is "Guest-" + first 12 hex of dae0000000000000...
    assert_eq!(
        st.users.get(&DAVE).map(|u| u.nick.as_str()),
        Some("Guest-dae000000000")
    );
    assert_eq!(st.nicks.get("guest-dae000000000"), Some(&DAVE));
    assert_eq!(st.nicks.get("carol"), Some(&CAROL));
    assert_eq!(st.nicks.len(), 4);
}

#[test]
fn register_from_restarted_incarnation_is_ignored() {
    let mut h = alice_bob();
    h.at(
        OA,
        20,
        Payload::ServerRestarted {
            server: ServerId(3),
            old_incarnation: Incarnation(1),
        },
    )
    .at(OB, 21, register(CAROL, "carol", None));
    let st = h.run();
    assert!(!st.users.contains_key(&CAROL));
    assert!(!st.users.contains_key(&BOB));
}

#[test]
fn register_taking_a_foreign_fallback_gets_guest() {
    let mut h = alice_bob();
    h.at(
        OB,
        20,
        register(CAROL, "Guest-b0b00000000000000000000000000002", None),
    );
    let st = h.run();
    assert_eq!(
        st.users.get(&CAROL).map(|u| u.nick.as_str()),
        Some("Guest-ca7010000000")
    );
}

// ---- Generation fence ----

#[test]
fn generation_fence_applies_to_the_actor() {
    let mut h = alice_bob();
    // Carol connects with generation 2: actor events stamped with Generation(0) are stale.
    let mut e = Event {
        origin: OA,
        seq: 0,
        stamp: stamp(OA, 15),
        session: Some((CAROL, Generation(2))),
        payload: connect(CAROL, "carol"),
    };
    let seq = h.seqs.entry(OA).or_insert(0);
    *seq += 1;
    e.seq = *seq;
    h.events.push(e);
    h.at(OA, 20, join(CAROL, "#c"));
    let st = h.run();
    assert!(st.channels.is_empty());
    // An actor event at the current generation applies.
    let mut fresh = Event {
        origin: OA,
        seq: 99,
        stamp: stamp(OA, 21),
        session: Some((CAROL, Generation(2))),
        payload: join(CAROL, "#c"),
    };
    let mut st2 = st.clone();
    apply(&mut st2, &fresh);
    assert_eq!(chan(&st2, "#c").members, members(&[(CAROL, OP)]));
    // A stale generation on a mode/kick by an op is ignored too.
    fresh.stamp = stamp(OA, 22);
    fresh.session = Some((CAROL, Generation(1)));
    fresh.payload = mode(CAROL, "#c", vec![flag(ChanFlag::Secret, true)]);
    apply(&mut st2, &fresh);
    assert!(!chan(&st2, "#c").modes.secret);
}

// ---- Split takeover (§3.2) ----

/// Side A (OA) creates `#x` at `a_join`. Side B (OB) creates `#x` at 200 during the split, ops a
/// friend, who kicks the victim, sets +k and a topic.
fn takeover(a_join: u64) -> (Vec<Event>, Vec<Event>) {
    let mut h = Hist::default();
    h.at(OA, 10, connect(ALICE, "alice"))
        .at(OB, 11, connect(BOB, "bob"))
        .at(OB, 12, connect(FRIEND, "friend"))
        .at(OB, 13, connect(VICTIM, "victim"))
        .at(OA, a_join, join(ALICE, "#x"))
        // +t, so the takeover's topic needs its op (new channels have no modes).
        .at(
            OA,
            a_join + 1,
            mode(ALICE, "#x", vec![flag(ChanFlag::TopicOps, true)]),
        )
        .at(OB, 200, join(BOB, "#x"))
        .at(OB, 201, join(FRIEND, "#x"))
        .at(OB, 202, join(VICTIM, "#x"))
        .at(OB, 203, mode(BOB, "#x", vec![op(FRIEND, true)]))
        .at(OB, 204, kick(FRIEND, "#x", VICTIM))
        .at(
            OB,
            205,
            mode(FRIEND, "#x", vec![ModeChange::Key(Some("sekrit".into()))]),
        )
        .at(OB, 206, topic(FRIEND, "#x", "owned"));
    h.events.into_iter().partition(|e| e.origin == OA)
}

fn log_of(first: &[Event], second: &[Event]) -> Log {
    let mut log = Log::new(State::new());
    for e in first.iter().chain(second) {
        log.insert(e.clone());
    }
    log
}

#[test]
fn split_takeover_is_voided_in_both_orders() {
    let (a, b) = takeover(100);
    let ab = log_of(&a, &b);
    let ba = log_of(&b, &a);
    assert_eq!(ab.hash(), ba.hash());
    assert_eq!(ab.state(), ba.state());
    let st = ab.state();
    assert_eq!(
        st.channels,
        BTreeMap::from([(
            "#x".to_owned(),
            Channel {
                name: "#x".into(),
                created: stamp(OA, 100),
                members: members(&[(ALICE, OP), (BOB, PLAIN), (FRIEND, PLAIN), (VICTIM, PLAIN)]),
                modes: ChannelModes {
                    topic_ops: true,
                    ..rules::DEFAULT_CHANNEL_MODES
                },
                topic: None,
                bans: BTreeMap::new(),
                excepts: BTreeMap::new(),
                invites: BTreeSet::new(),
            }
        )])
    );
    for s in [ALICE, BOB, FRIEND, VICTIM] {
        assert_eq!(user_chans(st, s), chans(&["#x"]));
    }
    // Voided events stay in the log.
    assert_eq!(ab.uncompacted_len(), 13);
}

#[test]
fn split_older_side_keeps_ops_in_both_orders() {
    // Mirror: A creates at 300, after B's creation at 200. B's chain stands; A's keyless join
    // hits B's +k and is ignored.
    let (a, b) = takeover(300);
    let ab = log_of(&a, &b);
    let ba = log_of(&b, &a);
    assert_eq!(ab.hash(), ba.hash());
    let st = ab.state();
    assert_eq!(
        st.channels,
        BTreeMap::from([(
            "#x".to_owned(),
            Channel {
                name: "#x".into(),
                created: stamp(OB, 200),
                members: members(&[(BOB, OP), (FRIEND, OP)]),
                modes: ChannelModes {
                    key: Some("sekrit".into()),
                    ..rules::DEFAULT_CHANNEL_MODES
                },
                topic: Some(Topic {
                    text: "owned".into(),
                    set_by: "friend!f@friend.example".into(),
                    set_at: stamp(OB, 206),
                }),
                bans: BTreeMap::new(),
                excepts: BTreeMap::new(),
                invites: BTreeSet::new(),
            }
        )])
    );
    assert_eq!(user_chans(st, ALICE), chans(&[]));
    assert_eq!(user_chans(st, VICTIM), chans(&[]));
    assert_eq!(user_chans(st, BOB), chans(&["#x"]));
    assert_eq!(user_chans(st, FRIEND), chans(&["#x"]));
}

// ---- Channel modes r D R c C u M Z, delayed join, no `&` channels ----

/// An introduction: ident = first letter, host = `<nick>.example`, with an account and TLS as given.
fn introduce(s: SessionId, nick: &str, account: Option<&str>, tls: bool) -> Payload {
    Payload::UserIntroduce {
        account_id: 0,
        session: s,
        nick: nick.into(),
        ident: nick[..1].into(),
        host: format!("{nick}.example"),
        ip: "192.0.2.1".into(),
        realname: nick.into(),
        account: account.map(str::to_owned),
        umodes: Default::default(),
        tls,
        invisible: false,
    }
}

fn reveal(s: SessionId, ch: &str) -> Payload {
    Payload::ChannelReveal {
        session: s,
        channel: ch.into(),
    }
}

/// Alice (OA, op of `#c`, account `alice`, TLS) and Bob (OB, no account, no TLS); `#c` has `+D` and Bob joined it
/// after.
fn deljoin() -> Hist {
    let mut h = Hist::default();
    h.at(OA, 10, introduce(ALICE, "alice", Some("alice"), true))
        .at(OB, 11, introduce(BOB, "bob", None, false))
        .at(OA, 20, join(ALICE, "#c"))
        .at(
            OA,
            21,
            mode(ALICE, "#c", vec![flag(ChanFlag::DelJoins, true)]),
        )
        .at(OB, 22, join(BOB, "#c"));
    h
}

const DELAYED: Membership = Membership {
    op: false,
    voice: false,
    delayed: true,
};

/// ircu2 `channel.c` 3705 (`CHFL_DELAYED` on a `+D` join), 1711-1716 (`-D` with hidden members sets `+d`), 3821-3826
/// (`+d` goes with the last hidden member): `+d` is derived, never stored.
#[test]
fn delayed_join_and_derived_plus_d() {
    let mut h = deljoin();
    let st = h.run();
    assert_eq!(
        chan(&st, "#c").members,
        members(&[(ALICE, OP), (BOB, DELAYED)])
    );
    assert!(!rules::was_del_joins(chan(&st, "#c")), "+D set: no +d");
    h.at(
        OA,
        23,
        mode(ALICE, "#c", vec![flag(ChanFlag::DelJoins, false)]),
    );
    let st = h.run();
    assert!(!chan(&st, "#c").modes.del_joins);
    assert_eq!(chan(&st, "#c").members[&BOB], DELAYED, "-D reveals nobody");
    assert!(
        rules::was_del_joins(chan(&st, "#c")),
        "-D with a hidden member: +d"
    );
    h.at(OB, 24, reveal(BOB, "#c"));
    let st = h.run();
    assert_eq!(chan(&st, "#c").members[&BOB], PLAIN);
    assert!(
        !rules::was_del_joins(chan(&st, "#c")),
        "the last reveal clears +d"
    );
}

/// ircu2 `m_topic.c` 84-87: a delayed member who changes the topic is revealed.
#[test]
fn topic_by_a_delayed_member_reveals() {
    let mut h = deljoin();
    h.at(OB, 23, topic(BOB, "#c", "hello"));
    let st = h.run();
    assert_eq!(chan(&st, "#c").members[&BOB], PLAIN);
    assert_eq!(
        chan(&st, "#c").topic.as_ref().map(|t| t.text.as_str()),
        Some("hello")
    );
    // A topic refused (`+t`, not op) reveals nobody.
    let mut h = deljoin();
    h.at(
        OA,
        23,
        mode(ALICE, "#c", vec![flag(ChanFlag::TopicOps, true)]),
    )
    .at(OB, 24, topic(BOB, "#c", "hello"));
    let st = h.run();
    assert_eq!(chan(&st, "#c").members[&BOB], DELAYED);
    assert_eq!(chan(&st, "#c").topic, None);
}

/// `ChannelReveal` only clears `delayed` of the member itself; a non-member's changes nothing.
#[test]
fn channel_reveal_only_touches_a_member() {
    let mut h = deljoin();
    h.at(OB, 12, introduce(CAROL, "carol", None, false))
        .at(OB, 23, reveal(CAROL, "#c"))
        .at(OB, 24, reveal(BOB, "#nope"));
    let st = h.run();
    assert_eq!(
        chan(&st, "#c").members,
        members(&[(ALICE, OP), (BOB, DELAYED)])
    );
    assert!(!st.channels.contains_key("#nope"));
}

/// ircu2 `channel.c` 3347-3350: a local user may not change `+R` (registration); OPMODE (`MODE_PARSE_FORCE`) may.
/// The other flags after `+p` set and clear like `+i`.
#[test]
fn plus_capital_r_only_through_opmode() {
    let mut h = Hist::default();
    h.at(OA, 10, introduce(ALICE, "alice", None, false))
        .at(OA, 20, join(ALICE, "#c"))
        .at(
            OA,
            21,
            mode(
                ALICE,
                "#c",
                vec![
                    flag(ChanFlag::Registered, true),
                    flag(ChanFlag::RegOnly, true),
                    flag(ChanFlag::NoColour, true),
                    flag(ChanFlag::NoCtcp, true),
                    flag(ChanFlag::NoPartMsgs, true),
                    flag(ChanFlag::ModerateNoReg, true),
                    flag(ChanFlag::TlsOnly, true),
                ],
            ),
        );
    let st = h.run();
    let m = &chan(&st, "#c").modes;
    assert!(!m.registered, "MODE +R from a user: refused");
    assert!(
        m.reg_only && m.no_colour && m.no_ctcp && m.no_part_msgs && m.moderate_noreg && m.tls_only
    );
    h.at(
        OA,
        22,
        Payload::UserMode {
            session: ALICE,
            changes: vec![UserModeChange::Oper {
                grant: ircu3_core::oper::OperGrant::Service {
                    class: "oper".into(),
                    scope: None,
                },
            }],
        },
    )
    .at(
        OA,
        23,
        Payload::OperMode {
            session: ALICE,
            channel: "#c".into(),
            changes: vec![flag(ChanFlag::Registered, true)],
        },
    );
    assert!(chan(&h.run(), "#c").modes.registered, "OPMODE +R");
    h.at(
        OA,
        24,
        mode(ALICE, "#c", vec![flag(ChanFlag::Registered, false)]),
    );
    assert!(
        chan(&h.run(), "#c").modes.registered,
        "MODE -R from a user: refused"
    );
}

/// ircu2 `channel.c` 1729-1749 and `CheckChannelTLS` 116-142: `+z` shows instead of `+Z` while a member is not on
/// TLS (ircu3 has no secure groups: a member is on TLS or not); derived, never stored.
#[test]
fn derived_plus_z() {
    let mut h = Hist::default();
    h.at(OA, 10, introduce(ALICE, "alice", None, true))
        .at(OB, 11, introduce(BOB, "bob", None, false))
        .at(OA, 20, join(ALICE, "#c"))
        .at(OB, 21, join(BOB, "#c"))
        .at(
            OA,
            22,
            mode(ALICE, "#c", vec![flag(ChanFlag::TlsOnly, true)]),
        );
    let st = h.run();
    assert!(
        rules::tls_insecure(chan(&st, "#c"), &st.users),
        "bob is not on TLS"
    );
    h.at(OB, 23, part(BOB, "#c"));
    let st = h.run();
    assert!(
        !rules::tls_insecure(chan(&st, "#c"), &st.users),
        "only TLS members"
    );
    h.at(OB, 24, join(BOB, "#c")).at(
        OA,
        25,
        mode(ALICE, "#c", vec![flag(ChanFlag::TlsOnly, false)]),
    );
    let st = h.run();
    assert!(!chan(&st, "#c").members.contains_key(&BOB), "+Z: 469");
    assert!(
        !rules::tls_insecure(chan(&st, "#c"), &st.users),
        "-Z: no +z"
    );
}

/// ircu2 `m_join.c` 214-228 numerics: `+r` is 477 `ERR_NEEDREGGEDNICK`, `+Z` is 469 `ERR_TLSONLYCHAN` (`s_err.c` 973;
/// 489 is `ERR_VOICENEEDED`).
#[test]
fn join_refusal_numerics() {
    assert_eq!(rules::JoinRefusal::NeedReggedNick.numeric(), 477);
    assert_eq!(rules::JoinRefusal::TlsOnly.numeric(), 469);
}

/// Has no `&` (server-local) channels (ircu2 with `FEAT_LOCAL_CHANNELS` off,
/// `m_join.c` 178-181): JOINs of `&foo` from two servers create nothing, and MODE, TOPIC, KICK and PART naming it
/// change nothing.
#[test]
fn has_no_local_channels() {
    let mut h = Hist::default();
    h.at(OA, 10, introduce(ALICE, "alice", None, false))
        .at(OB, 11, introduce(BOB, "bob", None, false))
        .at(OA, 12, introduce(CAROL, "carol", None, false))
        .at(OA, 20, join(ALICE, "&Foo"))
        .at(OB, 21, join(BOB, "&foo"))
        .at(OA, 22, join(CAROL, "&FOO"))
        .at(
            OB,
            23,
            mode(BOB, "&foo", vec![flag(ChanFlag::Moderated, true)]),
        )
        .at(OA, 24, topic(ALICE, "&foo", "ours"))
        .at(OA, 25, kick(ALICE, "&foo", CAROL))
        .at(OB, 26, part(BOB, "&foo"));
    let st = h.run();
    assert!(st.channels.is_empty());
    for sid in [ALICE, BOB, CAROL] {
        assert_eq!(user_chans(&st, sid), chans(&[]));
    }
}

// ---- Properties ----

fn cases() -> u32 {
    std::env::var("SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256)
}

const POOL: [SessionId; 5] = [ALICE, BOB, CAROL, DAVE, FRIEND];
const CHANS: [&str; 4] = ["#a", "#B", "#b", "bad"];
const NICKS: [&str; 4] = ["alice", "ALICE", "bob", "x"];

fn arb_change() -> impl Strategy<Value = ModeChange> {
    let s = || prop::sample::select(POOL.to_vec());
    let flags = prop::sample::select(vec![
        ChanFlag::InviteOnly,
        ChanFlag::Moderated,
        ChanFlag::NoExternal,
        ChanFlag::TopicOps,
        ChanFlag::Secret,
        ChanFlag::Private,
    ]);
    let masks = prop::sample::select(vec!["*!*@*", "A*!*@*", "a*!*@*", "*!*@h1.example", "?"]);
    prop_oneof![
        (flags, any::<bool>()).prop_map(|(flag, on)| ModeChange::Flag { flag, on }),
        prop::option::of(prop::sample::select(vec!["k", "K"]))
            .prop_map(|k| ModeChange::Key(k.map(str::to_owned))),
        prop::option::of(0u32..4).prop_map(ModeChange::Limit),
        (s(), any::<bool>()).prop_map(|(target, on)| ModeChange::Op { target, on }),
        (s(), any::<bool>()).prop_map(|(target, on)| ModeChange::Voice { target, on }),
        (masks.clone(), any::<bool>()).prop_map(|(m, on)| ModeChange::Ban { mask: m.into(), on }),
        (masks, any::<bool>()).prop_map(|(m, on)| ModeChange::Except { mask: m.into(), on }),
    ]
}

fn arb_channel_payload() -> impl Strategy<Value = Payload> {
    let s = || prop::sample::select(POOL.to_vec());
    let c = || prop::sample::select(CHANS.to_vec()).prop_map(str::to_owned);
    let n = || prop::sample::select(NICKS.to_vec()).prop_map(str::to_owned);
    prop_oneof![
        3 => (s(), n(), 0u8..2).prop_map(|(session, nick, h)| Payload::UserConnect {
            session,
            nick,
            ident: "u".into(),
            host: format!("h{h}.example"),
        }),
        1 => (s(), n()).prop_map(|(session, nick)| register_payload(session, nick)),
        1 => (s(), n()).prop_map(|(session, nick)| Payload::NickChange { session, nick }),
        1 => s().prop_map(quit),
        1 => (1u32..4).prop_map(|srv| Payload::ServerRestarted {
            server: ServerId(srv),
            old_incarnation: Incarnation(1),
        }),
        6 => (s(), c(), prop::option::of(prop::sample::select(vec!["k", "K"])))
            .prop_map(|(session, channel, key)| Payload::ChannelJoin {
                session,
                channel,
                key: key.map(str::to_owned),
            }),
        2 => (s(), c()).prop_map(|(session, channel)| Payload::ChannelPart {
            session,
            channel,
            reason: String::new(),
        }),
        2 => (s(), c(), s()).prop_map(|(session, channel, target)| Payload::ChannelKick {
            session,
            channel,
            target,
            reason: String::new(),
        }),
        4 => (s(), c(), prop::collection::vec(arb_change(), 0..5))
            .prop_map(|(session, channel, changes)| Payload::ChannelMode {
                session,
                channel,
                changes,
            }),
        1 => (s(), c(), prop::sample::select(vec!["", "t"])).prop_map(
            |(session, channel, text)| Payload::ChannelTopic {
                session,
                channel,
                text: text.into(),
            }
        ),
        2 => (s(), c(), s()).prop_map(|(session, channel, target)| Payload::ChannelInvite {
            session,
            channel,
            target,
        }),
        1 => (s(), prop::option::of(Just("a".to_owned())))
            .prop_map(|(session, message)| Payload::UserAway { session, message }),
        1 => (s(), any::<bool>()).prop_map(|(session, on)| invisible(session, on)),
        1 => (1u16..3).prop_map(|version| Payload::ActivateRules { version }),
    ]
}

fn register_payload(session: SessionId, nick: String) -> Payload {
    Payload::UserRegister {
        session,
        nick,
        ident: "r".into(),
        host: "h1.example".into(),
        realname: "R".into(),
        account: None,
        invisible: false,
    }
}

/// Builds a valid multi-origin history: seqs from 1, stamps strictly increasing per origin, with
/// wall-time ties across origins. Origins are servers 1..=3 at incarnation 1.
fn build(specs: &[(u8, u64, Payload)], v3_first: bool) -> Vec<Event> {
    let mut seqs: BTreeMap<OriginId, u64> = BTreeMap::new();
    let mut out = Vec::new();
    let mut wall = 1u64;
    let mut push = |o: OriginId, wall: u64, payload: Payload, out: &mut Vec<Event>| {
        let seq = seqs.entry(o).or_insert(0);
        *seq += 1;
        out.push(Event {
            origin: o,
            seq: *seq,
            stamp: stamp(o, wall),
            session: actor(&payload).map(|s| (s, Generation(0))),
            payload,
        });
    };
    if v3_first {
        push(OA, wall, Payload::ActivateRules { version: 3 }, &mut out);
    }
    for (srv, dw, p) in specs {
        wall += dw + 1;
        let o = OriginId {
            server: ServerId(u32::from(srv % 3) + 1),
            incarnation: Incarnation(1),
        };
        push(o, wall, p.clone(), &mut out);
    }
    out
}

fn arb_history() -> impl Strategy<Value = Vec<Event>> {
    (
        prop::collection::vec((any::<u8>(), 0u64..2, arb_channel_payload()), 0..80),
        prop::bool::weighted(0.9),
    )
        .prop_map(|(specs, v3)| build(&specs, v3))
}

fn check_invariants(st: &State) -> Result<(), TestCaseError> {
    // Nick map consistent.
    prop_assert_eq!(st.nicks.len(), st.users.len());
    for (key, sid) in &st.nicks {
        let u = st.users.get(sid);
        prop_assert!(u.is_some_and(|u| rules::casefold_rfc1459(&u.nick) == *key));
    }
    // user.channels == channels containing the user.
    for (sid, u) in &st.users {
        let containing: BTreeSet<String> = st
            .channels
            .iter()
            .filter(|(_, c)| c.members.contains_key(sid))
            .map(|(k, _)| k.clone())
            .collect();
        prop_assert_eq!(&u.channels, &containing, "user {}", sid);
    }
    for (key, c) in &st.channels {
        prop_assert!(!c.members.is_empty(), "empty channel {}", key);
        prop_assert_eq!(&rules::casefold_rfc1459(&c.name), key);
        prop_assert!(rules::valid_channel_name(&c.name));
        // Op/voice holders are members, and every member is an existing user.
        for sid in c.members.keys() {
            prop_assert!(st.users.contains_key(sid), "member {} not a user", sid);
        }
        prop_assert!(!(c.modes.secret && c.modes.private));
        prop_assert_ne!(c.modes.limit, Some(0));
        prop_assert!(c.bans.len() <= rules::LIST_CEILING);
        prop_assert!(c.excepts.len() <= rules::LIST_CEILING);
        for (k, e) in c.bans.iter().chain(&c.excepts) {
            prop_assert_eq!(&rules::casefold_rfc1459(&e.mask), k);
        }
        for inv in &c.invites {
            prop_assert!(!c.members.contains_key(inv));
        }
    }
    Ok(())
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    #[test]
    fn apply_never_panics_and_keeps_invariants(events in arb_history()) {
        let mut st = State::new();
        for e in &events {
            apply(&mut st, e);
            check_invariants(&st)?;
        }
    }

    /// Invite targets never being members only holds while invites are consumed on join; this
    /// property also checks that every delivery order through the Log converges to the fold in
    /// stamp order.
    #[test]
    fn any_delivery_order_converges(events in arb_history(), seed in any::<u64>()) {
        let mut expected = State::new();
        let mut sorted = events.clone();
        sorted.sort_by_key(|e| e.stamp);
        for e in &sorted {
            apply(&mut expected, e);
        }
        let mut rng = Rng(seed);
        for _ in 0..3 {
            let mut order = events.clone();
            for i in (1..order.len()).rev() {
                let j = rng.below(i + 1);
                order.swap(i, j);
            }
            let mut log = Log::new(State::new());
            for e in order {
                log.insert(e);
            }
            prop_assert_eq!(log.hash(), expected.hash());
            prop_assert_eq!(log.state(), &expected);
        }
    }
}
