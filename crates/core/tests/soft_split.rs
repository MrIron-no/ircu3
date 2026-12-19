//! Soft split (split-semantics.md, "Soft split"): a `Partition` keeps the users of the servers it cuts off as soft
//! users, a `Netsplit` removes them, and a `Merge` lets the users' own side decide about them while what this side did
//! to them (a kick, a mode, a kill, a G-line) stands.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::{apply, apply_with};
use ircu3_core::event::{ChanFlag, Event, ModeChange, Payload, SideRef, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::merge::{KillReason, SideState, merge_sides, merge_sides_at};
use ircu3_core::oper::OperGrant;
use ircu3_core::rules;
use ircu3_core::state::{Membership, State};

// ---- Fixtures ----

/// On server 1 (side A = {1, 2}).
const ALICE: SessionId = SessionId(0xa1);
/// On server 2 (side A).
const AMY: SessionId = SessionId(0xa2);
/// On server 3 (side B = {3}).
const BOB: SessionId = SessionId(0xb1);
/// On server 3 (side B).
const BEA: SessionId = SessionId(0xb2);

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

/// An event of `server` at `wall` ms (also its seq), acting as `session` if any.
fn ev(server: u32, wall: u64, session: Option<SessionId>, payload: Payload) -> Event {
    Event {
        origin: o(server),
        seq: wall,
        stamp: st(server, wall),
        session: session.map(|s| (s, Generation(0))),
        payload,
    }
}

fn run(mut s: State, events: &[Event]) -> State {
    for e in events {
        apply(&mut s, e);
        assert_eq!(s.validate(), Ok(()), "after {e:?}");
    }
    s
}

fn register(server: u32, wall: u64, sid: SessionId, nick: &str) -> Event {
    ev(
        server,
        wall,
        Some(sid),
        Payload::UserRegister {
            session: sid,
            nick: nick.into(),
            ident: nick.into(),
            host: format!("{nick}.example"),
            realname: String::new(),
            account: None,
            invisible: false,
        },
    )
}

fn join(server: u32, wall: u64, sid: SessionId, channel: &str, key: Option<&str>) -> Event {
    ev(
        server,
        wall,
        Some(sid),
        Payload::ChannelJoin {
            session: sid,
            channel: channel.into(),
            key: key.map(Into::into),
        },
    )
}

fn mode(server: u32, wall: u64, sid: SessionId, channel: &str, changes: Vec<ModeChange>) -> Event {
    ev(
        server,
        wall,
        Some(sid),
        Payload::ChannelMode {
            session: sid,
            channel: channel.into(),
            changes,
        },
    )
}

fn kick(server: u32, wall: u64, sid: SessionId, channel: &str, target: SessionId) -> Event {
    ev(
        server,
        wall,
        Some(sid),
        Payload::ChannelKick {
            session: sid,
            channel: channel.into(),
            target,
            reason: "out".into(),
        },
    )
}

fn partition(server: u32, wall: u64, side: &[u32]) -> Event {
    ev(
        server,
        wall,
        None,
        Payload::Partition {
            side: servers(side),
            cut: BTreeMap::new(),
        },
    )
}

fn netsplit(server: u32, wall: u64, cut: &[u32]) -> Event {
    ev(
        server,
        wall,
        None,
        Payload::Netsplit {
            servers: servers(cut),
        },
    )
}

/// The network before the split: alice (1) and bob (3) in #both (alice op, bob op), bob and bea in #b (bob op), amy
/// (2) with no channel.
fn whole() -> State {
    run(
        State::new(),
        &[
            register(1, 10, ALICE, "alice"),
            register(2, 11, AMY, "amy"),
            register(3, 12, BOB, "bob"),
            register(3, 13, BEA, "bea"),
            join(1, 20, ALICE, "#both", None),
            join(3, 21, BOB, "#both", None),
            mode(1, 22, ALICE, "#both", vec![op(BOB)]),
            join(3, 23, BOB, "#b", None),
            join(3, 24, BEA, "#b", None),
        ],
    )
}

fn op(target: SessionId) -> ModeChange {
    ModeChange::Op { target, on: true }
}

fn deop(target: SessionId) -> ModeChange {
    ModeChange::Op { target, on: false }
}

/// Side A ({1, 2}) and side B ({3}) of `whole()`, each right after its own `Partition`.
fn sides() -> (State, State) {
    let a = run(whole(), &[partition(1, 100, &[1, 2])]);
    let b = run(whole(), &[partition(3, 100, &[3])]);
    (a, b)
}

fn merged(sides: Vec<State>) -> ircu3_core::merge::MergeOutcome {
    let blobs: Vec<SideState> = sides.into_iter().map(|state| SideState { state }).collect();
    merge_sides(&blobs)
}

fn members(s: &State, name: &str) -> Vec<(SessionId, Membership)> {
    s.channels
        .get(&rules::casefold_rfc1459(name))
        .map(|c| c.members.iter().map(|(k, v)| (*k, *v)).collect())
        .unwrap_or_default()
}

// ---- Partition and Netsplit ----

/// The `Partition` keeps the cut-off server's users, their channels and nicks; their server is soft with the
/// Partition's stamp, and the fork base records their memberships.
#[test]
fn partition_keeps_soft_users_and_their_channels() {
    let before = whole();
    let (a, _) = sides();
    assert_eq!(
        a.users.keys().copied().collect::<Vec<_>>(),
        [ALICE, AMY, BOB, BEA]
    );
    assert_eq!(a.channels, before.channels);
    assert_eq!(a.nicks, before.nicks);
    assert_eq!(a.side, Some(servers(&[1, 2])));
    assert_eq!(a.soft_split, BTreeMap::from([(ServerId(3), st(1, 100))]));
    assert!(rules::is_soft(&a, &a.users[&BOB]));
    assert!(!rules::is_soft(&a, &a.users[&ALICE]));
    assert_eq!(rules::shown_servers(&a), servers(&[1, 2, 3]));
    let base = &a.fork_base[0].channels;
    assert_eq!(base["#both"].soft_members, BTreeMap::from([(BOB, OP)]));
    assert_eq!(
        base["#b"].soft_members,
        BTreeMap::from([(BOB, OP), (BEA, PLAIN)])
    );
}

/// A nested `Partition` keeps the earlier soft stamp and adds the newly cut-off server.
#[test]
fn nested_partition_adds_soft_servers_and_keeps_the_first_stamp() {
    let (a, _) = sides();
    let s = run(a, &[partition(1, 200, &[1])]);
    assert_eq!(
        s.soft_split,
        BTreeMap::from([(ServerId(2), st(1, 200)), (ServerId(3), st(1, 100))])
    );
    assert_eq!(s.users.len(), 4);
}

/// A JOIN to a channel only soft users keep is a JOIN to an existing channel: no op, and `+i`/`+k` apply.
#[test]
fn join_to_a_channel_kept_by_soft_users_gets_no_op_and_is_checked() {
    let (a, _) = sides();
    let s = run(a.clone(), &[join(1, 200, ALICE, "#b", None)]);
    assert_eq!(members(&s, "#b"), [(ALICE, PLAIN), (BOB, OP), (BEA, PLAIN)]);
    assert_eq!(s.channels["#b"].created, a.channels["#b"].created);

    let locked = |change: ModeChange| {
        let mut w = whole();
        w = run(w, &[mode(3, 30, BOB, "#b", vec![change])]);
        run(w, &[partition(1, 100, &[1, 2])])
    };
    let invite = locked(ModeChange::Flag {
        flag: ChanFlag::InviteOnly,
        on: true,
    });
    let s = run(invite, &[join(1, 200, ALICE, "#b", None)]);
    assert_eq!(members(&s, "#b"), [(BOB, OP), (BEA, PLAIN)], "+i refuses");
    let keyed = locked(ModeChange::Key(Some("sekrit".into())));
    let refused = run(keyed.clone(), &[join(1, 200, ALICE, "#b", Some("wrong"))]);
    assert_eq!(
        members(&refused, "#b"),
        [(BOB, OP), (BEA, PLAIN)],
        "+k refuses"
    );
    let admitted = run(keyed, &[join(1, 200, ALICE, "#b", Some("sekrit"))]);
    assert_eq!(
        members(&admitted, "#b"),
        [(ALICE, PLAIN), (BOB, OP), (BEA, PLAIN)]
    );
}

/// A nick claim onto a soft user's nick collides as with any holder (`m_nick.c` 408-497): in the same second both
/// are killed, and the soft user's kill leaves its tombstone, so the kill stands when its side merges back.
#[test]
fn claiming_a_soft_users_nick_collides() {
    let (a, _) = sides();
    let s = run(
        a,
        &[ev(
            1,
            200,
            Some(ALICE),
            Payload::NickChange {
                session: ALICE,
                nick: "Bob".into(),
            },
        )],
    );
    assert!(!s.users.contains_key(&ALICE));
    assert!(!s.users.contains_key(&BOB));
    assert!(!s.nicks.contains_key("bob"));
    assert!(s.soft_kills.contains_key(&BOB));
}

/// The `Netsplit` removes exactly the users of the named soft servers, as the `Partition` used to (emptied channels
/// go); it ignores servers that are not soft, is idempotent, and applies only from a server of the side.
#[test]
fn netsplit_removes_exactly_the_named_soft_servers_users() {
    let (a, _) = sides();
    let far = run(a.clone(), &[netsplit(3, 200, &[3])]);
    assert_eq!(far, a, "not from a server of the side");
    let other = run(a.clone(), &[netsplit(1, 200, &[4])]);
    assert_eq!(other, a, "not a soft server");
    let s = run(a.clone(), &[netsplit(2, 200, &[3, 4])]);
    assert_eq!(s.users.keys().copied().collect::<Vec<_>>(), [ALICE, AMY]);
    assert_eq!(members(&s, "#both"), [(ALICE, OP)]);
    assert!(!s.channels.contains_key("#b"));
    assert!(s.soft_split.is_empty());
    assert!(s.fork_base[0].channels["#b"].soft_members.is_empty());
    assert_eq!(rules::shown_servers(&s), servers(&[1, 2]));
    assert_eq!(run(s.clone(), &[netsplit(1, 300, &[3])]), s, "idempotent");
}

/// A `Netsplit` that races the `Merge` taking its server back changes nothing.
#[test]
fn netsplit_after_the_merge_is_ignored() {
    let (a, b) = sides();
    let healed = merged(vec![a, b]).state;
    assert!(healed.soft_split.is_empty());
    assert_eq!(run(healed.clone(), &[netsplit(1, 300, &[3])]), healed);
}

// ---- Merge ----

/// A soft copy gives way to the user's own side: a nick change and a part there win, nobody is killed.
/// The sides record their fork at their own `Partition`, which the side that loses sight of the other first records
/// earlier: a change the later side took in between (here a topic of `#b`, held only by the other side's soft users;
/// a P10 `TOPIC` from the gateway's side, say) is in its fork base but never reached the other side. Its instance is
/// then no shadow of the soft users' own side (that side's base differs), and the topic stays as IRCu's burst keeps
/// the newer topic (`ms_topic`, `ircd/m_topic.c` 207-208). Before, the instance counted as unchanged since its fork
/// and the soft users' side decided alone: the topic was lost.
#[test]
fn a_change_after_the_other_sides_fork_is_no_shadow() {
    let (mut a, b) = sides();
    let topic = ircu3_core::state::Topic {
        text: "seen by side A only".into(),
        set_by: "p10.example".into(),
        set_at: st(1, 90),
    };
    a.channels.get_mut("#b").expect("#b").topic = Some(topic.clone());
    a.fork_base[0]
        .channels
        .get_mut("#b")
        .expect("base of #b")
        .topic = Some(topic.clone());
    let out = merged(vec![a, b]);
    assert_eq!(out.state.channels["#b"].topic, Some(topic));
    assert_eq!(members(&out.state, "#b"), [(BOB, OP), (BEA, PLAIN)]);
}

#[test]
fn merge_takes_soft_users_from_their_own_side() {
    let (a, b) = sides();
    let b = run(
        b,
        &[
            ev(
                3,
                200,
                Some(BOB),
                Payload::NickChange {
                    session: BOB,
                    nick: "robert".into(),
                },
            ),
            ev(
                3,
                201,
                Some(BOB),
                Payload::ChannelPart {
                    session: BOB,
                    channel: "#both".into(),
                    reason: String::new(),
                },
            ),
        ],
    );
    let out = merged(vec![a, b]);
    assert!(out.kills.is_empty() && out.net_riders.is_empty());
    assert_eq!(out.state.users[&BOB].nick, "robert");
    assert_eq!(out.state.nicks["robert"], BOB);
    assert!(!out.state.nicks.contains_key("bob"));
    assert_eq!(members(&out.state, "#both"), [(ALICE, OP)]);
    assert!(out.state.soft_split.is_empty());
    assert_eq!(out.state.validate(), Ok(()));
}

/// A user its own side had quit is gone after the merge, reported for the split reason.
#[test]
fn a_soft_user_its_side_quit_goes_with_the_split_reason() {
    let (a, b) = sides();
    let b = run(
        b,
        &[ev(
            3,
            200,
            Some(BEA),
            Payload::UserQuit {
                session: BEA,
                reason: "bye".into(),
            },
        )],
    );
    let out = merged(vec![a, b]);
    assert!(!out.state.users.contains_key(&BEA));
    assert_eq!(out.soft_gone, BTreeSet::from([BEA]));
    assert_eq!(members(&out.state, "#b"), [(BOB, OP)]);
}

/// A KICK of a soft user on this side stands at the heal, whatever its own side holds.
#[test]
fn a_kick_of_a_soft_user_survives_the_heal() {
    let (a, b) = sides();
    let a = run(a, &[kick(1, 200, ALICE, "#both", BOB)]);
    assert_eq!(members(&a, "#both"), [(ALICE, OP)]);
    let out = merged(vec![a, b]);
    assert_eq!(members(&out.state, "#both"), [(ALICE, OP)]);
    assert!(out.state.users.contains_key(&BOB));
    assert!(!out.state.users[&BOB].channels.contains("#both"));
    assert_eq!(out.state.validate(), Ok(()));
}

/// The kick stands also when it emptied the channel on this side and a local JOIN made a new instance there.
#[test]
fn a_kick_that_emptied_the_channel_survives_the_heal() {
    let mut w = whole();
    w = run(
        w,
        &[
            join(1, 30, ALICE, "#b", None),
            mode(3, 31, BOB, "#b", vec![op(ALICE)]),
        ],
    );
    let a = run(
        w.clone(),
        &[
            partition(1, 100, &[1, 2]),
            kick(1, 200, ALICE, "#b", BEA),
            kick(1, 201, ALICE, "#b", BOB),
        ],
    );
    let b = run(w, &[partition(3, 100, &[3])]);
    let out = merged(vec![a, b]);
    assert_eq!(members(&out.state, "#b"), [(ALICE, OP)]);
}

/// Mode changes of soft members on this side stand at the heal (three-way against the fork): a deop here wins over
/// the unchanged op there; an op given on the user's own side meanwhile stands too.
#[test]
fn mode_changes_of_soft_members_survive_the_heal() {
    let (a, b) = sides();
    let a = run(a, &[mode(1, 200, ALICE, "#both", vec![deop(BOB)])]);
    let b = run(b, &[mode(3, 200, BOB, "#b", vec![op(BEA)])]);
    let out = merged(vec![a, b]);
    assert_eq!(members(&out.state, "#both"), [(ALICE, OP), (BOB, PLAIN)]);
    assert_eq!(members(&out.state, "#b"), [(BOB, OP), (BEA, OP)]);
    assert!(out.kills.is_empty() && out.net_riders.is_empty());
}

/// A local JOIN during the split meets the same channel instance: at the heal the TS is equal, so the joiner keeps
/// its plain membership and nobody is deopped or kicked as a Net Rider.
#[test]
fn a_join_during_the_split_merges_without_deop_or_net_rider() {
    let (a, b) = sides();
    let a = run(a, &[join(1, 200, ALICE, "#b", None)]);
    let out = merged(vec![a, b]);
    let c = &out.state.channels["#b"];
    assert_eq!(c.created, whole().channels["#b"].created);
    assert_eq!(
        members(&out.state, "#b"),
        [(ALICE, PLAIN), (BOB, OP), (BEA, PLAIN)]
    );
    assert!(out.net_riders.is_empty());
}

/// A KILL of a soft user leaves a tombstone; at the heal the user's own copy goes too, reported with the killer's
/// reason, and the tombstone is settled.
#[test]
fn a_kill_of_a_soft_user_survives_the_heal() {
    let (a, b) = sides();
    let grant = OperGrant::Service {
        class: "oper".into(),
        scope: None,
    };
    let a = run(
        a,
        &[
            ev(
                1,
                200,
                Some(ALICE),
                Payload::UserMode {
                    session: ALICE,
                    changes: vec![UserModeChange::Oper { grant }],
                },
            ),
            ev(
                1,
                201,
                Some(ALICE),
                Payload::UserKill {
                    session: ALICE,
                    target: BOB,
                    reason: "go away".into(),
                },
            ),
        ],
    );
    assert!(!a.users.contains_key(&BOB));
    assert_eq!(a.soft_kills[&BOB].server, ServerId(3));
    assert_eq!(a.soft_kills[&BOB].reason, "go away");
    let out = merged(vec![a, b]);
    assert!(!out.state.users.contains_key(&BOB));
    assert_eq!(
        out.kills,
        BTreeMap::from([(BOB, KillReason::Killed("go away".into()))])
    );
    assert!(out.state.soft_kills.is_empty());
    assert_eq!(members(&out.state, "#b"), [(BEA, PLAIN)]);
    assert_eq!(out.state.validate(), Ok(()));
}

/// A G-line set here removes matching soft users at once; at the heal the merge enforces it on their own copies.
#[test]
fn a_gline_of_a_soft_user_survives_the_heal() {
    let (a, b) = sides();
    let grant = OperGrant::Service {
        class: "oper".into(),
        scope: None,
    };
    let a = run(
        a,
        &[
            ev(
                1,
                200,
                Some(ALICE),
                Payload::UserMode {
                    session: ALICE,
                    changes: vec![UserModeChange::Oper { grant }],
                },
            ),
            ev(
                1,
                201,
                Some(ALICE),
                Payload::GlineSet {
                    session: ALICE,
                    mask: "*@bob.example".into(),
                    reason: "spam".into(),
                    expire_ms: 3_600_000,
                    lifetime_ms: 0,
                    active: Some(true),
                },
            ),
        ],
    );
    assert!(!a.users.contains_key(&BOB));
    let blobs = vec![SideState { state: a }, SideState { state: b }];
    let out = merge_sides_at(&blobs, Some(st(1, 300)));
    assert!(!out.state.users.contains_key(&BOB));
    assert!(out.glined.contains_key(&BOB));
}

/// Two sides that both hold the users of a third soft (its own side is not merging) keep them soft, from the
/// earliest Partition; a kill on one side stays as a tombstone for the heal with the third.
#[test]
fn soft_on_every_merging_side_stays_soft() {
    let w = whole();
    let a = run(w.clone(), &[partition(1, 100, &[1])]);
    let grant = OperGrant::Service {
        class: "oper".into(),
        scope: None,
    };
    let b = run(
        w,
        &[
            partition(2, 90, &[2]),
            ev(
                2,
                200,
                Some(AMY),
                Payload::UserMode {
                    session: AMY,
                    changes: vec![UserModeChange::Oper { grant }],
                },
            ),
            ev(
                2,
                201,
                Some(AMY),
                Payload::UserKill {
                    session: AMY,
                    target: BEA,
                    reason: "k".into(),
                },
            ),
        ],
    );
    let out = merged(vec![a, b]);
    assert_eq!(
        out.state.soft_split,
        BTreeMap::from([(ServerId(3), st(2, 90))])
    );
    assert!(out.state.users.contains_key(&BOB));
    assert!(!out.state.users.contains_key(&BEA));
    assert_eq!(out.state.soft_kills[&BEA].server, ServerId(3));
    assert!(rules::is_soft(&out.state, &out.state.users[&BOB]));
    // The heal with the third side settles both.
    let c = run(whole(), &[partition(3, 95, &[3])]);
    let healed = merged(vec![out.state, c]);
    assert!(healed.state.soft_split.is_empty());
    assert!(healed.state.soft_kills.is_empty());
    assert!(!healed.state.users.contains_key(&BEA));
    assert!(healed.state.users.contains_key(&BOB));
}

/// One side passed stage 2 (`Netsplit`), the other did not: the users come back by the union rule.
#[test]
fn asymmetric_netsplit_merges_by_union() {
    let (a, b) = sides();
    let a = run(a, &[netsplit(1, 200, &[3])]);
    let out = merged(vec![a, b]);
    assert_eq!(out.state.users.len(), 4);
    assert_eq!(members(&out.state, "#both"), [(ALICE, OP), (BOB, OP)]);
    assert_eq!(members(&out.state, "#b"), [(BOB, OP), (BEA, PLAIN)]);
}

/// The merged state does not depend on the order of the sides, also with soft users and tombstones.
#[test]
fn soft_merge_is_order_free() {
    let (a, b) = sides();
    let a = run(
        a,
        &[
            kick(1, 200, ALICE, "#both", BOB),
            join(2, 201, AMY, "#b", None),
        ],
    );
    let ab = merged(vec![a.clone(), b.clone()]);
    let ba = merged(vec![b, a]);
    assert_eq!(ab.state.hash(), ba.state.hash());
    assert_eq!(ab, ba);
}

/// A server cut off (soft), then taken back in by a growth checkpoint (a `Merge` with one side naming it, as when it
/// restarted and joined the branch by snapshot) is no longer soft: a user it brings afterwards stays when the old
/// incarnation's `Netsplit` comes.
#[test]
fn a_growth_checkpoint_ends_the_soft_split_of_the_server_it_takes_in() {
    let s = run(whole(), &[partition(1, 30, &[1, 2])]);
    assert!(s.soft_split.contains_key(&ServerId(3)));
    let blob = SideState { state: s.clone() };
    let refs = vec![SideRef {
        side: servers(&[1, 2, 3]),
        cut: BTreeMap::new(),
        max_stamp: Stamp::ZERO,
        hash: blob.hash(),
    }];
    let blobs = BTreeMap::from([(blob.hash(), blob)]);
    let mut s = s;
    assert_eq!(
        apply_with(
            &mut s,
            &ev(1, 40, None, Payload::Merge { sides: refs }),
            &blobs
        ),
        Ok(())
    );
    assert!(s.soft_split.is_empty(), "{:?}", s.soft_split);
    const BOX: SessionId = SessionId(0xb3);
    let s = run(
        s,
        &[
            register(3, 50, BOX, "box"),
            join(3, 51, BOX, "#new", None),
            netsplit(1, 60, &[3]),
        ],
    );
    assert!(s.users.contains_key(&BOX), "the new user was removed");
}
