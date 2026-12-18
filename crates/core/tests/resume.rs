//! Resume core (resume.md): one table per apply rule of the four resume payloads, the deterministic race
//! between a take and an expiry, the `Partition` step for resumable sessions (orphan holds only after a leaf
//! failure, hydra.md "Owner-uplink domain"),
//! `ServerRestarted` orphaning, the merge rules (higher generation, orphan loses at equal generations, held records
//! of a dead incarnation kept), and the local-operator rule.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::{apply, attached};
use ircu3_core::apply_resume::ORPHAN_QUIT;
use ircu3_core::event::{Event, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{AttachId, Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::merge::{SideState, merge_sides};
use ircu3_core::netconfig::{self, NetConfig, NetFeatures, NetMember, NetQuorum, NetRole};
use ircu3_core::oper::{OperGrant, OperScope};
use ircu3_core::state::{Held, HydraSession, ResumeState, Standby, State, User};
use proptest::prelude::*;

// ---- Fixtures ----

const U: SessionId = SessionId(0x0a);
const OLD: [u8; 32] = [0x11; 32];
const NEW: [u8; 32] = [0x22; 32];
const HOLD_MS: u64 = 60_000;

fn oi(server: u32, incarnation: u64) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(incarnation),
    }
}

fn o(server: u32) -> OriginId {
    oi(server, 1)
}

fn servers(ids: &[u32]) -> BTreeSet<ServerId> {
    ids.iter().map(|i| ServerId(*i)).collect()
}

fn member(id: u32, role: NetRole, votes: u16) -> NetMember {
    NetMember {
        id: ServerId(id),
        name: format!("s{id}"),
        role,
        votes,
        address: Some(format!("s{id}:7000")),
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        client_address: None,
    }
}

/// Hubs s1-s3, leaves s4-s6: a `Partition` from the whole network is a leaf failure iff its side holds all three
/// hubs.
fn config() -> NetConfig {
    let mut members: Vec<NetMember> = (1..=3).map(|i| member(i, NetRole::Hub, 1)).collect();
    members.extend((4..=6).map(|i| member(i, NetRole::Leaf, 0)));
    NetConfig {
        version: 1,
        name: "net".into(),
        admin_key: netconfig::public_key(&[7; 32]),
        members,
        links: vec![],
        features: NetFeatures::default(),
        limits: Default::default(),
        quorum: NetQuorum::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: ircu3_core::oper::default_oper_classes(),
        p10: None,
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    }
}

fn configured() -> State {
    let mut s = State::new();
    s.network = Some(config());
    s
}

/// A state with user U ("alice") owned by `owner`, without a resume token.
fn plain(owner: OriginId) -> State {
    let mut s = configured();
    s.users.insert(
        U,
        User {
            nick: "alice".into(),
            ident: "id".into(),
            host: "host.example".into(),
            owner,
            generation: Generation(0),
            realname: String::new(),
            account: None,
            away: None,
            channels: BTreeSet::new(),
            invisible: false,
            nick_ts: Stamp::ZERO,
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
    s.nicks.insert("alice".into(), U);
    s
}

/// An event from `origin` at wall clock `wall`, stamped with generation `generation` for U.
fn evw(origin: OriginId, seq: u64, wall: u64, generation: u32, payload: Payload) -> Event {
    Event {
        origin,
        seq,
        stamp: Stamp {
            wall_ms: wall,
            counter: 0,
            server: origin.server,
            incarnation: origin.incarnation,
        },
        session: Some((U, Generation(generation))),
        payload,
    }
}

fn ev(origin: OriginId, seq: u64, generation: u32, payload: Payload) -> Event {
    evw(origin, seq, 1000 + seq, generation, payload)
}

fn token(hash: Option<[u8; 32]>) -> Payload {
    Payload::ResumeToken {
        session: U,
        token_hash: hash,
        tls: true,
        hold_ms: HOLD_MS,
    }
}

fn hold(until_ms: u64, away: Option<&str>) -> Payload {
    Payload::ResumeHold {
        session: U,
        until_ms,
        quit: "Connection closed".into(),
        away: away.map(str::to_owned),
    }
}

fn take(old: [u8; 32], new: [u8; 32]) -> Payload {
    Payload::ResumeTake {
        session: U,
        old_hash: old,
        token_hash: new,
        tls: false,
    }
}

fn expire() -> Payload {
    Payload::ResumeExpire {
        session: U,
        reason: "Connection closed".into(),
    }
}

fn applied(mut s: State, events: &[Event]) -> State {
    for e in events {
        apply(&mut s, e);
        if let Some(n) = netsplit_after(&s, e) {
            apply(&mut s, &n);
        }
    }
    s
}

/// After a `Partition`, the `Netsplit` the side's leader emits right after it (split-semantics.md, "Soft split": the
/// node ends the soft split at once), naming every server the state holds soft; `None` for any other event.
fn netsplit_after(s: &State, e: &Event) -> Option<Event> {
    if !matches!(e.payload, Payload::Partition { .. }) || s.soft_split.is_empty() {
        return None;
    }
    Some(Event {
        seq: e.seq + 1,
        stamp: Stamp {
            counter: e.stamp.counter + 1,
            ..e.stamp
        },
        session: None,
        payload: Payload::Netsplit {
            servers: s.soft_split.keys().copied().collect(),
        },
        ..e.clone()
    })
}

/// U owned by server 1 with token `OLD`.
fn resumable() -> State {
    applied(plain(o(1)), &[ev(o(1), 1, 0, token(Some(OLD)))])
}

/// [`resumable`] held until wall clock 5000.
fn held() -> State {
    applied(resumable(), &[ev(o(1), 2, 0, hold(5000, None))])
}

/// U owned by leaf server 4 with token `OLD`.
fn resumable_leaf() -> State {
    applied(plain(o(4)), &[ev(o(4), 1, 0, token(Some(OLD)))])
}

/// [`resumable_leaf`] held until wall clock 5000.
fn held_leaf() -> State {
    applied(resumable_leaf(), &[ev(o(4), 2, 0, hold(5000, None))])
}

fn resume_of(s: &State) -> &ResumeState {
    s.users[&U].resume.as_ref().expect("resumable")
}

fn held_of(s: &State) -> Option<&Held> {
    resume_of(s).held.as_ref()
}

// ---- ResumeToken ----

#[test]
fn token_sets_rotates_and_clears() {
    let s = resumable();
    assert_eq!(
        resume_of(&s),
        &ResumeState {
            token_hash: OLD,
            tls: true,
            hold_ms: HOLD_MS,
            held: None,
        }
    );
    let s = applied(s, &[ev(o(1), 2, 0, token(Some(NEW)))]);
    assert_eq!(resume_of(&s).token_hash, NEW);
    let s = applied(s, &[ev(o(1), 3, 0, token(None))]);
    assert_eq!(s.users[&U].resume, None);
}

#[test]
fn token_rejects() {
    let cases: Vec<(&str, State, Event)> = vec![
        (
            "another server",
            plain(o(1)),
            ev(o(2), 1, 0, token(Some(OLD))),
        ),
        (
            "a stale generation",
            {
                let mut s = plain(o(1));
                s.users.get_mut(&U).expect("u").generation = Generation(2);
                s
            },
            ev(o(1), 1, 1, token(Some(OLD))),
        ),
        ("while held", held(), ev(o(1), 3, 0, token(Some(NEW)))),
        ("while held, clearing", held(), ev(o(1), 3, 0, token(None))),
    ];
    for (what, s, e) in cases {
        let before = s.clone();
        assert_eq!(applied(s, &[e]), before, "{what}");
    }
}

// ---- ResumeHold ----

#[test]
fn hold_by_the_owner() {
    let s = held();
    assert_eq!(
        held_of(&s),
        Some(&Held {
            until_ms: 5000,
            quit: "Connection closed".into(),
            brb: false,
            prev_away: None,
            orphan: false,
        })
    );
    assert_eq!(s.users[&U].away, None);
    assert_eq!(s.users[&U].owner, o(1), "a hold does not move the session");
}

#[test]
fn brb_hold_sets_the_away_message_and_keeps_the_old_one() {
    let mut s = resumable();
    s.users.get_mut(&U).expect("u").away = Some("lunch".into());
    let s = applied(s, &[ev(o(1), 2, 0, hold(5000, Some("Software updates")))]);
    let h = held_of(&s).expect("held");
    assert!(h.brb);
    assert_eq!(h.prev_away.as_deref(), Some("lunch"));
    assert_eq!(s.users[&U].away.as_deref(), Some("Software updates"));
}

#[test]
fn hold_rejects() {
    let cases: Vec<(&str, State, Event)> = vec![
        (
            "not resumable",
            plain(o(1)),
            ev(o(1), 2, 0, hold(5000, None)),
        ),
        (
            "another server",
            resumable(),
            ev(o(2), 2, 0, hold(5000, None)),
        ),
        (
            "already held",
            held(),
            ev(o(1), 3, 0, hold(9000, Some("x"))),
        ),
        (
            "a stale generation",
            resumable(),
            ev(o(1), 2, 7, hold(5000, None)),
        ),
    ];
    for (what, s, e) in cases {
        let before = s.clone();
        assert_eq!(applied(s, &[e]), before, "{what}");
    }
}

// ---- ResumeTake ----

#[test]
fn take_on_another_server_moves_the_session() {
    let mut s = resumable();
    s.users.get_mut(&U).expect("u").away = Some("lunch".into());
    let s = applied(s, &[ev(o(1), 2, 0, hold(5000, Some("brb")))]);
    let s = applied(s, &[evw(o(2), 9, 4999, 0, take(OLD, NEW))]);
    let u = &s.users[&U];
    assert_eq!(u.owner, o(2));
    assert_eq!(u.generation, Generation(1));
    assert_eq!(u.away.as_deref(), Some("lunch"), "BRB's away replaced");
    assert_eq!(
        u.resume,
        Some(ResumeState {
            token_hash: NEW,
            tls: false,
            hold_ms: HOLD_MS,
            held: None,
        })
    );
    assert_eq!(u.nick, "alice");
}

#[test]
fn take_of_a_live_session_on_the_same_server() {
    let s = applied(resumable(), &[ev(o(1), 5, 0, take(OLD, NEW))]);
    assert_eq!(s.users[&U].owner, o(1));
    assert_eq!(s.users[&U].generation, Generation(1));
    assert_eq!(resume_of(&s).token_hash, NEW);
}

#[test]
fn take_rejects() {
    let restarted = {
        let mut s = held();
        s.restarted.insert(ServerId(2), Incarnation(2));
        s
    };
    let cases: Vec<(&str, State, Event)> = vec![
        ("not resumable", plain(o(1)), ev(o(2), 9, 0, take(OLD, NEW))),
        ("a wrong token", held(), ev(o(2), 9, 0, take(NEW, NEW))),
        (
            "at the deadline",
            held(),
            evw(o(2), 9, 5000, 0, take(OLD, NEW)),
        ),
        (
            "after the deadline",
            held(),
            evw(o(2), 9, 7000, 0, take(OLD, NEW)),
        ),
        ("a stale generation", held(), ev(o(2), 9, 3, take(OLD, NEW))),
        (
            "a restarted incarnation",
            restarted,
            ev(oi(2, 1), 9, 0, take(OLD, NEW)),
        ),
    ];
    for (what, s, e) in cases {
        let before = s.clone();
        assert_eq!(applied(s, &[e]), before, "{what}");
    }
}

/// Two servers take with the same token: the first in the order rotates the hash and bumps the generation, so the
/// second (stamped with the old generation and naming the old hash) changes nothing.
#[test]
fn concurrent_takes_only_the_first_applies() {
    let first = evw(o(2), 9, 3000, 0, take(OLD, NEW));
    let second = evw(o(3), 9, 3001, 0, take(OLD, [0x33; 32]));
    let s = applied(held(), &[first, second]);
    assert_eq!(s.users[&U].owner, o(2));
    assert_eq!(s.users[&U].generation, Generation(1));
    assert_eq!(resume_of(&s).token_hash, NEW);
}

#[test]
fn take_of_a_hydra_session_makes_this_event_the_primary() {
    let mut s = held();
    let standby = AttachId { origin: o(3), n: 4 };
    s.users.get_mut(&U).expect("u").hydra = Some(HydraSession {
        primary: AttachId { origin: o(1), n: 1 },
        standbys: BTreeMap::from([(
            standby,
            Standby {
                acked: true,
                since: Stamp::ZERO,
                uplinks: Default::default(),
            },
        )]),
        token_hash: [9; 32],
        ip: "192.0.2.1".into(),
        acked_servers: servers(&[3]),
        domain: servers(&[1, 2, 3]),
    });
    let s = applied(s, &[evw(o(2), 9, 3000, 0, take(OLD, NEW))]);
    let h = s.users[&U].hydra.as_ref().expect("still hydra");
    assert_eq!(h.primary, AttachId { origin: o(2), n: 9 });
    assert!(h.standbys.is_empty());
    assert_eq!(h.acked_servers, servers(&[3]), "monotone");
}

/// There are no local operators: a resumed operator keeps its grant on any server, scope included (the scope still
/// bounds what it may do there).
#[test]
fn an_operator_keeps_its_grant_when_resumed_on_another_server() {
    let grant = OperGrant::Oper {
        class: "oper".into(),
        scope: Some(OperScope::Servers(vec![ServerId(1)])),
        entry: "admin".into(),
        node: ServerId(1),
    };
    for taker in [1, 2] {
        let mut s = held();
        s.users.get_mut(&U).expect("u").oper = Some(grant.clone());
        let after = applied(s, &[evw(o(taker), 9, 3000, 0, take(OLD, NEW))]);
        assert_eq!(
            after.users[&U].oper,
            Some(grant.clone()),
            "taken on {taker}"
        );
    }
}

/// The new owner replicates the address of the connection that took the session over (`UserAddress`); from any
/// server but the owner's it changes nothing (rule 4).
#[test]
fn the_new_owner_replicates_the_takeover_address() {
    let addr = || Payload::UserAddress {
        session: U,
        host: "new.example.org".into(),
        ip: "203.0.113.9".into(),
    };
    for (from, applies) in [(2, true), (3, false)] {
        let s = held();
        let s = applied(s, &[evw(o(2), 9, 3000, 0, take(OLD, NEW))]);
        let before = s.users[&U].clone();
        let s = applied(s, &[evw(o(from), 10, 3001, 1, addr())]);
        let u = &s.users[&U];
        if applies {
            assert_eq!(
                (u.host.as_str(), u.ip.as_str()),
                ("new.example.org", "203.0.113.9")
            );
        } else {
            assert_eq!(*u, before, "from {from}");
        }
    }
}

// ---- ResumeExpire ----

#[test]
fn expire_only_at_or_after_the_deadline() {
    let early = applied(held(), &[evw(o(1), 9, 4999, 0, expire())]);
    assert!(early.users.contains_key(&U));
    let at = applied(held(), &[evw(o(3), 9, 5000, 0, expire())]);
    assert!(!at.users.contains_key(&U), "from any server");
    assert!(at.nicks.is_empty());
    let live = applied(resumable(), &[evw(o(1), 9, 9000, 0, expire())]);
    assert!(live.users.contains_key(&U), "not held");
}

/// A take and an expiry race: the order is by stamp, the take needs `stamp < until` and the expiry `stamp >= until`,
/// so exactly one applies, whichever server made which.
#[test]
fn take_and_expire_race_deterministically() {
    for (take_wall, survives) in [(4999, true), (5000, false), (5001, false)] {
        let t = evw(o(2), 9, take_wall, 0, take(OLD, NEW));
        let x = evw(o(3), 9, 5000, 0, expire());
        let mut events = [t, x];
        events.sort_by_key(Event::order_key);
        let s = applied(held(), &events);
        assert_eq!(s.users.contains_key(&U), survives, "take at {take_wall}");
        if survives {
            assert_eq!(s.users[&U].owner, o(2));
            assert_eq!(held_of(&s), None);
        }
    }
}

// ---- Partition ----

fn part(side: &[u32]) -> Event {
    Event {
        origin: o(side[0]),
        seq: 60,
        stamp: Stamp {
            wall_ms: 2000,
            counter: 0,
            server: ServerId(side[0]),
            incarnation: Incarnation(1),
        },
        session: None,
        payload: Payload::Partition {
            side: servers(side),
            cut: BTreeMap::new(),
        },
    }
}

#[test]
fn resumable_users_are_attached_everywhere() {
    assert!(attached(&resumable().users[&U], &servers(&[2])));
    assert!(!attached(&plain(o(1)).users[&U], &servers(&[2])));
}

#[test]
fn partition_holds_a_resumable_session_as_an_orphan_after_a_leaf_failure() {
    let s = applied(resumable_leaf(), &[part(&[1, 2, 3, 5])]);
    assert_eq!(
        held_of(&s),
        Some(&Held {
            until_ms: 2000 + HOLD_MS,
            quit: ORPHAN_QUIT.into(),
            brb: false,
            prev_away: None,
            orphan: true,
        })
    );
    assert_eq!(s.users[&U].owner, o(4), "still owned by the absent server");
    // Resumable there: a take on the leaf failure side moves it.
    let s = applied(s, &[evw(o(2), 70, 3000, 0, take(OLD, NEW))]);
    assert_eq!(s.users[&U].owner, o(2));
    assert_eq!(held_of(&s), None);
}

#[test]
fn partition_table() {
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, State, Vec<u32>, Option<(bool, u64)>)> = vec![
        (
            "owner inside, hub split: kept live",
            resumable_leaf(),
            vec![1, 4],
            Some((false, 0)),
        ),
        (
            "owner inside, leaf failure: kept live",
            resumable_leaf(),
            vec![1, 2, 3, 4],
            Some((false, 0)),
        ),
        (
            "owner outside, hub split: removed (no orphan across a hub split)",
            resumable_leaf(),
            vec![2, 3, 5],
            None,
        ),
        (
            "owner outside, leaf failure: orphan held",
            resumable_leaf(),
            vec![1, 2, 3],
            Some((true, 2000 + HOLD_MS)),
        ),
        (
            "already held, owner outside, leaf failure: orphan, deadline kept",
            held_leaf(),
            vec![1, 2, 3],
            Some((true, 5000)),
        ),
        (
            "not resumable, owner outside, leaf failure: removed",
            plain(o(4)),
            vec![1, 2, 3],
            None,
        ),
        (
            "a hub owner is never cut off by a leaf failure: hub split, removed",
            resumable(),
            vec![2, 3, 4, 5, 6],
            None,
        ),
        (
            "owner on a hub, inside: kept live",
            resumable(),
            vec![1],
            Some((false, 0)),
        ),
    ];
    for (what, s, side, want) in cases {
        let s = applied(s, &[part(&side)]);
        let got = s.users.get(&U).map(|u| {
            let h = u.resume.as_ref().and_then(|r| r.held.as_ref());
            (h.is_some_and(|h| h.orphan), h.map_or(0, |h| h.until_ms))
        });
        assert_eq!(got, want, "{what}");
    }
}

#[test]
fn partition_promotes_a_hydra_standby_before_orphaning() {
    let with_hydra = |acked: bool| {
        let mut s = resumable_leaf();
        s.users.get_mut(&U).expect("u").account = Some("acct".into());
        s.users.get_mut(&U).expect("u").hydra = Some(HydraSession {
            primary: AttachId { origin: o(4), n: 1 },
            standbys: BTreeMap::from([(
                AttachId { origin: o(2), n: 4 },
                Standby {
                    acked,
                    since: Stamp::ZERO,
                    uplinks: Default::default(),
                },
            )]),
            token_hash: [9; 32],
            ip: "192.0.2.1".into(),
            acked_servers: if acked {
                servers(&[2])
            } else {
                BTreeSet::new()
            },
            domain: servers(&[1, 2, 3]),
        });
        applied(s, &[part(&[1, 2, 3])])
    };
    let promoted = with_hydra(true);
    assert_eq!(promoted.users[&U].owner, o(2));
    assert_eq!(held_of(&promoted), None);
    let orphan = with_hydra(false);
    assert_eq!(orphan.users[&U].owner, o(4));
    assert!(held_of(&orphan).is_some_and(|h| h.orphan));
}

/// [`held_leaf`] as a Hydra session with an acknowledged standby on hub 2.
fn held_hydra_leaf() -> State {
    let mut s = held_leaf();
    let u = s.users.get_mut(&U).expect("u");
    u.account = Some("acct".into());
    u.hydra = Some(HydraSession {
        primary: AttachId { origin: o(4), n: 1 },
        standbys: BTreeMap::from([(
            AttachId { origin: o(2), n: 4 },
            Standby {
                acked: true,
                since: Stamp::ZERO,
                uplinks: Default::default(),
            },
        )]),
        token_hash: [9; 32],
        ip: "192.0.2.1".into(),
        acked_servers: servers(&[2]),
        domain: servers(&[1, 2, 3]),
    });
    s
}

/// A held session (`BRB`, or a primary lost with nothing to take over) is never promoted: its standbys stay attached
/// and the session waits for a `RESUME` or its expiry. A `Partition` that loses its owner holds it as an orphan, a
/// restart of its owner too, and a `HydraPromote` does not apply.
#[test]
fn a_held_hydra_session_is_never_promoted() {
    let standby = AttachId { origin: o(2), n: 4 };
    let s = applied(held_hydra_leaf(), &[part(&[1, 2, 3])]);
    assert_eq!(s.users[&U].owner, o(4), "not promoted by a Partition");
    assert_eq!(s.users[&U].generation, Generation(0));
    assert!(held_of(&s).is_some_and(|h| h.orphan));
    assert!(
        s.users[&U]
            .hydra
            .as_ref()
            .expect("hydra")
            .standbys
            .contains_key(&standby)
    );
    let s = applied(held_hydra_leaf(), &[restarted(4, 1)]);
    let u = s.users.get(&U).expect("held, not removed");
    assert_eq!(u.owner, o(4), "not promoted by a restart");
    assert!(held_of(&s).is_some_and(|h| h.orphan));
    let promote = Payload::HydraPromote {
        session: U,
        to: standby,
        keep_old: false,
    };
    let s = applied(held_hydra_leaf(), &[ev(o(4), 9, 0, promote)]);
    assert_eq!(s.users[&U].owner, o(4), "HydraPromote of a held session");
    // A take still works, and detaches every standby.
    let s = applied(held_hydra_leaf(), &[evw(o(3), 9, 3000, 0, take(OLD, NEW))]);
    assert_eq!(s.users[&U].owner, o(3));
    assert!(
        s.users[&U]
            .hydra
            .as_ref()
            .expect("hydra")
            .standbys
            .is_empty()
    );
}

// ---- ServerRestarted ----

fn restarted(server: u32, old: u64) -> Event {
    Event {
        origin: oi(server, old + 1),
        seq: 1,
        stamp: Stamp {
            wall_ms: 3000,
            counter: 0,
            server: ServerId(server),
            incarnation: Incarnation(old + 1),
        },
        session: None,
        payload: Payload::ServerRestarted {
            server: ServerId(server),
            old_incarnation: Incarnation(old),
        },
    }
}

#[test]
fn server_restarted_orphans_a_resumable_session() {
    let s = applied(resumable(), &[restarted(1, 1)]);
    assert!(held_of(&s).is_some_and(|h| h.orphan && h.until_ms == 3000 + HOLD_MS));
    // The restarted server's new incarnation (or any other) can take it.
    let s2 = applied(s.clone(), &[evw(oi(1, 2), 5, 4000, 0, take(OLD, NEW))]);
    assert_eq!(s2.users[&U].owner, oi(1, 2));
    // A plain user goes as before.
    let p = applied(plain(o(1)), &[restarted(1, 1)]);
    assert!(!p.users.contains_key(&U));
    // Expiry ends the orphan.
    let gone = applied(s, &[evw(o(2), 6, 3000 + HOLD_MS, 0, expire())]);
    assert!(!gone.users.contains_key(&U));
}

// ---- Merge ----

fn side_state(s: &State, side: &[u32]) -> SideState {
    let mut s = s.clone();
    s.side = Some(servers(side));
    SideState { state: s }
}

/// Resume during a leaf failure: the hubs' side orphaned and then resumed the session (generation 1); the cut-off
/// leaf kept it live (generation 0). The resumed record wins whole.
#[test]
fn merge_resumed_on_the_leaf_failure_side_wins() {
    let owner_side = applied(resumable_leaf(), &[part(&[4])]);
    let hub_side = applied(
        resumable_leaf(),
        &[
            part(&[1, 2, 3, 5, 6]),
            evw(o(2), 70, 3000, 0, take(OLD, NEW)),
        ],
    );
    for sides in [
        [
            side_state(&owner_side, &[4]),
            side_state(&hub_side, &[1, 2, 3, 5, 6]),
        ],
        [
            side_state(&hub_side, &[1, 2, 3, 5, 6]),
            side_state(&owner_side, &[4]),
        ],
    ] {
        let out = merge_sides(&sides);
        let u = &out.state.users[&U];
        assert_eq!(u.owner, o(2));
        assert_eq!(u.generation, Generation(1));
        assert_eq!(u.resume.as_ref().map(|r| r.token_hash), Some(NEW));
    }
}

/// Nobody resumed across the split: the orphan placeholder loses to the owner side's record, in either side order.
#[test]
fn merge_orphan_loses_to_the_owners_record() {
    let mut owner_side = applied(resumable_leaf(), &[part(&[4])]);
    owner_side.users.get_mut(&U).expect("u").away = Some("still here".into());
    let hub_side = applied(resumable_leaf(), &[part(&[1, 2, 3, 5, 6])]);
    assert!(held_of(&hub_side).is_some_and(|h| h.orphan));
    for sides in [
        [
            side_state(&owner_side, &[4]),
            side_state(&hub_side, &[1, 2, 3, 5, 6]),
        ],
        [
            side_state(&hub_side, &[1, 2, 3, 5, 6]),
            side_state(&owner_side, &[4]),
        ],
    ] {
        let out = merge_sides(&sides);
        let u = &out.state.users[&U];
        assert_eq!(held_of(&out.state), None);
        assert_eq!(u.away.as_deref(), Some("still here"));
        assert_eq!(out.hydra_merge_conflict, 0);
    }
}

/// One side saw the owner's server restart and orphaned the session; the other did not. The merged state keeps the
/// orphan (the live record of the dead incarnation is dropped).
#[test]
fn merge_keeps_an_orphan_of_a_restarted_incarnation() {
    let saw_restart = applied(resumable(), &[restarted(1, 1)]);
    let other = resumable();
    let out = merge_sides(&[
        side_state(&saw_restart, &[1, 2]),
        side_state(&other, &[3, 4]),
    ]);
    assert!(held_of(&out.state).is_some_and(|h| h.orphan));
    // Not resumable: the dead incarnation's user is dropped as before.
    let p_saw = applied(plain(o(1)), &[restarted(1, 1)]);
    let out = merge_sides(&[
        side_state(&p_saw, &[1, 2]),
        side_state(&plain(o(1)), &[3, 4]),
    ]);
    assert!(!out.state.users.contains_key(&U));
}

proptest! {
    /// Random resume payloads never panic and keep the nick index.
    #[test]
    fn random_resume_payloads(
        kind in 0u8..4,
        server in 1u32..4,
        wall in 0u64..10_000,
        generation in 0u32..3,
        hash in any::<[u8; 32]>(),
    ) {
        let payload = match kind {
            0 => token(Some(hash)),
            1 => hold(wall, Some("r")),
            2 => take(hash, NEW),
            _ => expire(),
        };
        let e = evw(o(server), 9, wall, generation, payload);
        let mut s = held();
        apply(&mut s, &e);
        prop_assert_eq!(s.users.contains_key(&U), s.nicks.values().any(|s| *s == U));
    }
}
