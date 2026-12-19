//! Hydra core (hydra.md, stages, and the final rule): one table per apply rule
//! of the six Hydra payloads (accepted and rejected cases), the session-actor rule, `ServerRestarted` promotion (a
//! leaf's sessions only), the attachment hook the client layer's projection uses, the `Partition` step (migration
//! only on a leaf failure, measured against the current side's hubs; a hub split removes the far side's copy), the
//! merge generation rule over split histories, promotion at a merge, and properties of applying random Hydra
//! histories.
//!
//! Expected values are written out by hand; the rendezvous choice re-derives `blake3(session, gen, server)` from the
//! design, not from the code under test.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::{apply, attached};
use ircu3_core::apply_hydra::{
    config_hubs, current_side, domain_failure, eligible, hubs_of, is_whole, leaf_failure,
    next_domain,
};
use ircu3_core::encoding;
use ircu3_core::event::{Event, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{AttachId, Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::merge::{KillReason, SideState, merge_sides};
use ircu3_core::netconfig::{self, NetConfig, NetFeatures, NetMember, NetQuorum, NetRole};
use ircu3_core::rules;
use ircu3_core::state::{HydraSession, Standby, State, User};
use proptest::prelude::*;

// ---- Fixtures ----

const U: SessionId = SessionId(0x0a);
const V: SessionId = SessionId(0x0b);
const TOKEN: [u8; 32] = [0x11; 32];
const IP: &str = "192.0.2.1";
const ACCT: &str = "acct";

fn o(server: u32) -> OriginId {
    oi(server, 1)
}

fn oi(server: u32, incarnation: u64) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(incarnation),
    }
}

fn at(server: u32, n: u64) -> AttachId {
    AttachId {
        origin: o(server),
        n,
    }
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

/// Hubs s1-s3, leaves s4-s6.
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

/// A state with the network config above (also as its chain rooted at the state's genesis `admin_root`, so a
/// merge keeps it) and no users.
fn configured() -> State {
    let mut s = State::genesis(Some(netconfig::public_key(&[7; 32])));
    let config = config();
    s.network_chain.push(netconfig::ChainEntry::Signed {
        parent: None,
        signed: netconfig::SignedNetConfig {
            signature: config.sign(&[7; 32]),
            config: config.clone(),
            votes: 3,
        },
        quorum: None,
    });
    s.network = Some(config);
    s
}

/// `s` with `server`'s role in the network config (and its chain, signed again) made a leaf.
fn as_leaf(mut s: State, server: u32) -> State {
    let leaf = |c: &mut NetConfig| {
        for m in &mut c.members {
            if m.id == ServerId(server) {
                m.role = NetRole::Leaf;
            }
        }
    };
    if let Some(c) = s.network.as_mut() {
        leaf(c);
    }
    for e in &mut s.network_chain {
        if let netconfig::ChainEntry::Signed { signed, .. } = e {
            leaf(&mut signed.config);
            signed.signature = signed.config.sign(&[7; 32]);
        }
    }
    s
}

fn new_user(nick: &str, owner: OriginId, account: Option<&str>) -> User {
    User {
        nick: nick.into(),
        ident: "id".into(),
        host: "host.example".into(),
        owner,
        generation: Generation(0),
        realname: String::new(),
        account: account.map(str::to_owned),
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
    }
}

fn add_user(s: &mut State, sid: SessionId, nick: &str, owner: OriginId, account: Option<&str>) {
    s.users.insert(sid, new_user(nick, owner, account));
    s.nicks.insert(rules::casefold_rfc1459(nick), sid);
}

/// `configured()` with user U ("alice", account `acct`) owned by server 1.
fn with_user() -> State {
    let mut s = configured();
    add_user(&mut s, U, "alice", o(1), Some(ACCT));
    s
}

/// The session the payload names (the actor), for `Event::session`.
fn session_of(p: &Payload) -> Option<SessionId> {
    match p {
        Payload::NickChange { session, .. }
        | Payload::UserQuit { session, .. }
        | Payload::ChannelJoin { session, .. }
        | Payload::HydraEnable { session, .. }
        | Payload::HydraAttach { session, .. }
        | Payload::HydraAck { session, .. }
        | Payload::HydraDetach { session, .. }
        | Payload::HydraPromote { session, .. }
        | Payload::HydraRekey { session, .. } => Some(*session),
        _ => None,
    }
}

/// An event from `origin` stamped with generation `generation` for the payload's session.
fn evg(origin: OriginId, seq: u64, generation: u32, payload: Payload) -> Event {
    Event {
        origin,
        seq,
        stamp: Stamp {
            wall_ms: 1000 + seq,
            counter: 0,
            server: origin.server,
            incarnation: origin.incarnation,
        },
        session: session_of(&payload).map(|s| (s, Generation(generation))),
        payload,
    }
}

fn ev(origin: OriginId, seq: u64, payload: Payload) -> Event {
    evg(origin, seq, 0, payload)
}

/// The uplinks the fixtures declare by default: every hub of [`config`] (a server linked to each hub).
fn all_hubs() -> BTreeSet<ServerId> {
    servers(&[1, 2, 3])
}

fn enable(sid: SessionId) -> Payload {
    enable_up(sid, &[1, 2, 3])
}

/// `HydraEnable` declaring `uplinks`.
fn enable_up(sid: SessionId, uplinks: &[u32]) -> Payload {
    Payload::HydraEnable {
        session: sid,
        token_hash: TOKEN,
        ip: IP.into(),
        uplinks: servers(uplinks),
    }
}

fn attach(sid: SessionId, a: AttachId) -> Payload {
    attach_up(sid, a, &[1, 2, 3])
}

/// `HydraAttach` declaring `uplinks`.
fn attach_up(sid: SessionId, a: AttachId, uplinks: &[u32]) -> Payload {
    Payload::HydraAttach {
        session: sid,
        attach: a,
        account: ACCT.into(),
        ip: IP.into(),
        uplinks: servers(uplinks),
    }
}

fn ack(sid: SessionId, a: AttachId) -> Payload {
    Payload::HydraAck {
        session: sid,
        attach: a,
        server: a.origin.server,
    }
}

fn detach(sid: SessionId, a: AttachId) -> Payload {
    Payload::HydraDetach {
        session: sid,
        attach: a,
        reason: "bye".into(),
    }
}

fn promote(sid: SessionId, to: AttachId, keep_old: bool) -> Payload {
    Payload::HydraPromote {
        session: sid,
        to,
        keep_old,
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

fn hydra(s: &State, sid: SessionId) -> &HydraSession {
    s.users[&sid].hydra.as_ref().expect("hydra session")
}

/// U enabled on server 1 (primary `at(1, 1)`), standbys `at(2, 7)` and `at(3, 8)` attached; `acked` of them acked.
fn session(acked: &[AttachId]) -> State {
    let mut events = vec![
        ev(o(1), 1, enable(U)),
        ev(o(2), 7, attach(U, at(2, 7))),
        ev(o(3), 8, attach(U, at(3, 8))),
    ];
    for (i, a) in acked.iter().enumerate() {
        events.push(ev(o(1), 20 + i as u64, ack(U, *a)));
    }
    let s = applied(with_user(), &events);
    assert_eq!(s.hydra_invariants(), Ok(()));
    s
}

/// A standby attached by an event of server `server` with seq `seq` (stamp as [`evg`] makes it).
fn standby(acked: bool, server: u32, seq: u64) -> Standby {
    Standby {
        acked,
        since: Stamp {
            wall_ms: 1000 + seq,
            counter: 0,
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        uplinks: all_hubs(),
    }
}

// ---- HydraEnable ----

#[test]
fn enable_creates_the_session_with_the_events_attach_id() {
    let s = applied(with_user(), &[ev(o(1), 4, enable(U))]);
    assert_eq!(
        hydra(&s, U),
        &HydraSession {
            primary: at(1, 4),
            standbys: BTreeMap::new(),
            token_hash: TOKEN,
            ip: IP.into(),
            acked_servers: BTreeSet::new(),
            domain: servers(&[1, 2, 3]),
        }
    );
    assert_eq!(s.users[&U].owner, o(1));
    assert_eq!(s.users[&U].generation, Generation(0));
}

#[test]
fn enable_rejects() {
    let no_account = {
        let mut s = configured();
        add_user(&mut s, U, "alice", o(1), None);
        s
    };
    let no_config = {
        let mut s = with_user();
        s.network = None;
        s
    };
    let cases: Vec<(&str, State, Event)> = vec![
        ("no account", no_account, ev(o(1), 1, enable(U))),
        ("no network config", no_config, ev(o(1), 1, enable(U))),
        (
            "not the owner's server",
            with_user(),
            ev(o(2), 1, enable(U)),
        ),
        (
            "owner's server, other incarnation",
            with_user(),
            ev(oi(1, 2), 1, enable(U)),
        ),
        ("unknown session", with_user(), ev(o(1), 1, enable(V))),
        (
            "stale generation",
            {
                let mut s = with_user();
                s.users.get_mut(&U).expect("U").generation = Generation(2);
                s
            },
            evg(o(1), 1, 1, enable(U)),
        ),
        ("newer generation", with_user(), evg(o(1), 1, 1, enable(U))),
        (
            "no session in the envelope",
            with_user(),
            Event {
                session: None,
                ..ev(o(1), 1, enable(U))
            },
        ),
        (
            "already enabled",
            applied(with_user(), &[ev(o(1), 1, enable(U))]),
            ev(
                o(1),
                2,
                Payload::HydraEnable {
                    session: U,
                    token_hash: [0x99; 32],
                    ip: "198.51.100.1".into(),
                    uplinks: all_hubs(),
                },
            ),
        ),
    ];
    for (name, before, e) in cases {
        let after = applied(before.clone(), std::slice::from_ref(&e));
        assert_eq!(after, before, "{name}");
    }
}

#[test]
fn enable_limits_sessions_per_account() {
    let mut s = configured();
    // Five sessions of `acct` already enabled, on servers 1-5 (one per server keeps the fixture simple).
    for i in 0..rules::MAX_HYDRA_SESSIONS_PER_ACCOUNT as u32 {
        let sid = SessionId(0x100 + u128::from(i));
        add_user(&mut s, sid, &format!("n{i}"), o(1 + i), Some(ACCT));
        apply(&mut s, &ev(o(1 + i), 1, enable(sid)));
        assert!(s.users[&sid].hydra.is_some(), "session {i}");
    }
    add_user(&mut s, U, "alice", o(1), Some(ACCT));
    add_user(&mut s, V, "bob", o(1), Some("other"));
    let before = s.clone();
    apply(&mut s, &ev(o(1), 2, enable(U)));
    assert_eq!(s, before, "a sixth session of the account");
    apply(&mut s, &ev(o(1), 3, enable(V)));
    assert!(
        s.users[&V].hydra.is_some(),
        "another account is not limited"
    );
    // Ending one session frees a slot.
    apply(
        &mut s,
        &ev(
            o(1),
            4,
            Payload::UserQuit {
                session: SessionId(0x100),
                reason: "bye".into(),
            },
        ),
    );
    apply(&mut s, &ev(o(1), 5, enable(U)));
    assert!(s.users[&U].hydra.is_some());
}

// ---- HydraIntroduce ----

/// `HydraIntroduce` of `sid` as `nick` with `account`, declaring `uplinks`, from the address [`IP`].
fn introduce(sid: SessionId, nick: &str, account: Option<&str>, uplinks: &[u32]) -> Payload {
    Payload::HydraIntroduce {
        account_id: 0,
        account_flags: 0,
        session: sid,
        nick: nick.into(),
        ident: "id".into(),
        host: "host.example".into(),
        ip: IP.into(),
        realname: "Alice".into(),
        account: account.map(str::to_owned),
        umodes: Default::default(),
        tls: true,
        invisible: false,
        token_hash: TOKEN,
        uplinks: servers(uplinks),
    }
}

/// A `HydraIntroduce` event, stamped as a new user's events are (generation 0).
fn introduce_ev(origin: OriginId, seq: u64, payload: Payload) -> Event {
    let session = match &payload {
        Payload::HydraIntroduce { session, .. } => *session,
        _ => unreachable!("a HydraIntroduce"),
    };
    Event {
        session: Some((session, Generation(0))),
        ..ev(origin, seq, payload)
    }
}

#[test]
fn hydra_introduce_creates_the_user_as_a_hydra_session() {
    let s = applied(
        configured(),
        &[introduce_ev(
            o(1),
            6,
            introduce(U, "alice", Some(ACCT), &[1, 2]),
        )],
    );
    let user = &s.users[&U];
    assert_eq!(
        (
            user.nick.as_str(),
            user.account.as_deref(),
            user.ip.as_str()
        ),
        ("alice", Some(ACCT), IP)
    );
    assert!(user.umodes.tls, "introduced as UserIntroduce does (+z)");
    assert_eq!((user.owner, user.generation), (o(1), Generation(0)));
    assert_eq!(
        hydra(&s, U),
        &HydraSession {
            primary: at(1, 6),
            standbys: BTreeMap::new(),
            token_hash: TOKEN,
            ip: IP.into(),
            acked_servers: BTreeSet::new(),
            domain: servers(&[1, 2]),
        }
    );
    assert_eq!(s.hydra_invariants(), Ok(()));
}

/// Without what the Hydra part needs the user is still introduced, as an ordinary user.
#[test]
fn hydra_introduce_without_the_hydra_conditions_introduces_an_ordinary_user() {
    let no_config = {
        let mut s = configured();
        s.network = None;
        s
    };
    let limit_reached = {
        let mut s = configured();
        for i in 0..rules::MAX_HYDRA_SESSIONS_PER_ACCOUNT as u32 {
            let sid = SessionId(0x100 + u128::from(i));
            add_user(&mut s, sid, &format!("n{i}"), o(1 + i), Some(ACCT));
            apply(&mut s, &ev(o(1 + i), 1, enable(sid)));
        }
        s
    };
    let cases: Vec<(&str, State, Payload)> = vec![
        (
            "no account",
            configured(),
            introduce(U, "alice", None, &[1]),
        ),
        (
            "no network config",
            no_config,
            introduce(U, "alice", Some(ACCT), &[1]),
        ),
        (
            "no uplink",
            configured(),
            introduce(U, "alice", Some(ACCT), &[]),
        ),
        (
            "the account's session limit",
            limit_reached,
            introduce(U, "alice", Some(ACCT), &[1]),
        ),
    ];
    for (name, before, payload) in cases {
        let s = applied(before, &[introduce_ev(o(1), 9, payload)]);
        let user = s
            .users
            .get(&U)
            .unwrap_or_else(|| panic!("{name}: introduced"));
        assert_eq!(user.nick, "alice", "{name}");
        assert!(user.hydra.is_none(), "{name}: no Hydra session");
    }
}

/// A `HydraIntroduce` for a session that exists already changes nothing: it never makes an existing user a Hydra
/// session.
#[test]
fn hydra_introduce_of_an_existing_session_changes_nothing() {
    let before = with_user();
    let after = applied(
        before.clone(),
        &[introduce_ev(
            o(1),
            3,
            introduce(U, "alice", Some(ACCT), &[1]),
        )],
    );
    assert_eq!(after, before);
}

// ---- HydraAttach ----

#[test]
fn attach_adds_an_unacked_standby() {
    let s = applied(
        with_user(),
        &[ev(o(1), 1, enable(U)), ev(o(2), 7, attach(U, at(2, 7)))],
    );
    let h = hydra(&s, U);
    assert_eq!(
        h.standbys,
        BTreeMap::from([(at(2, 7), standby(false, 2, 7))])
    );
    assert!(h.acked_servers.is_empty());
    assert!(!eligible(&s.users[&U], &at(2, 7)));
}

#[test]
fn attach_rejects() {
    let enabled = || applied(with_user(), &[ev(o(1), 1, enable(U))]);
    let three = || {
        applied(
            enabled(),
            &[
                ev(o(2), 2, attach(U, at(2, 2))),
                ev(o(3), 3, attach(U, at(3, 3))),
                ev(o(4), 4, attach(U, at(4, 4))),
            ],
        )
    };
    let restarted = || {
        let mut s = enabled();
        s.restarted.insert(ServerId(2), Incarnation(2));
        s
    };
    let cases: Vec<(&str, State, Event)> = vec![
        ("not enabled", with_user(), ev(o(2), 7, attach(U, at(2, 7)))),
        (
            "not from the standby's own server",
            enabled(),
            ev(o(3), 7, attach(U, at(2, 7))),
        ),
        (
            "standby's server, other incarnation",
            enabled(),
            ev(oi(2, 2), 7, attach(U, at(2, 7))),
        ),
        (
            "on the owner's server",
            enabled(),
            ev(o(1), 7, attach(U, at(1, 7))),
        ),
        (
            "second attachment on one server",
            applied(enabled(), &[ev(o(2), 7, attach(U, at(2, 7)))]),
            ev(o(2), 8, attach(U, at(2, 8))),
        ),
        (
            "duplicate attach id",
            applied(enabled(), &[ev(o(2), 7, attach(U, at(2, 7)))]),
            ev(o(2), 9, attach(U, at(2, 7))),
        ),
        (
            "a fourth standby",
            three(),
            ev(o(5), 5, attach(U, at(5, 5))),
        ),
        (
            "other account",
            enabled(),
            ev(
                o(2),
                7,
                Payload::HydraAttach {
                    session: U,
                    attach: at(2, 7),
                    account: "other".into(),
                    ip: IP.into(),
                    uplinks: all_hubs(),
                },
            ),
        ),
        (
            "other IP",
            enabled(),
            ev(
                o(2),
                7,
                Payload::HydraAttach {
                    session: U,
                    attach: at(2, 7),
                    account: ACCT.into(),
                    ip: "198.51.100.1".into(),
                    uplinks: all_hubs(),
                },
            ),
        ),
        (
            "stale generation",
            {
                let mut s = enabled();
                s.users.get_mut(&U).expect("U").generation = Generation(1);
                s
            },
            evg(o(2), 7, 0, attach(U, at(2, 7))),
        ),
        (
            "restarted incarnation",
            restarted(),
            ev(o(2), 7, attach(U, at(2, 7))),
        ),
        (
            "non-member server",
            enabled(),
            ev(o(9), 7, attach(U, at(9, 7))),
        ),
    ];
    for (name, before, e) in cases {
        let after = applied(before.clone(), std::slice::from_ref(&e));
        assert_eq!(after, before, "{name}");
    }
}

// ---- HydraAck ----

#[test]
fn ack_by_the_owner_makes_the_standby_eligible() {
    let s = session(&[at(2, 7)]);
    let h = hydra(&s, U);
    assert!(h.standbys[&at(2, 7)].acked);
    assert!(!h.standbys[&at(3, 8)].acked);
    assert_eq!(h.acked_servers, servers(&[2]));
    assert!(eligible(&s.users[&U], &at(2, 7)));
    assert!(!eligible(&s.users[&U], &at(3, 8)));
    assert!(!eligible(&s.users[&U], &at(4, 1)), "no such standby");
}

#[test]
fn ack_rejects() {
    let cases: Vec<(&str, Event)> = vec![
        ("not the owner", ev(o(2), 30, ack(U, at(2, 7)))),
        (
            "server is not the standby's",
            ev(
                o(1),
                30,
                Payload::HydraAck {
                    session: U,
                    attach: at(2, 7),
                    server: ServerId(3),
                },
            ),
        ),
        ("unknown standby", ev(o(1), 30, ack(U, at(4, 1)))),
        ("newer generation", evg(o(1), 30, 1, ack(U, at(2, 7)))),
        ("unknown session", ev(o(1), 30, ack(V, at(2, 7)))),
    ];
    for (name, e) in cases {
        let before = session(&[]);
        let after = applied(before.clone(), std::slice::from_ref(&e));
        assert_eq!(after, before, "{name}");
    }
}

// ---- HydraDetach ----

#[test]
fn detach_by_the_standby_or_the_owner() {
    for by in [o(2), o(1)] {
        let s = applied(session(&[at(2, 7)]), &[ev(by, 30, detach(U, at(2, 7)))]);
        let h = hydra(&s, U);
        assert_eq!(
            h.standbys.keys().copied().collect::<Vec<_>>(),
            vec![at(3, 8)],
            "by {by}"
        );
        assert_eq!(h.acked_servers, servers(&[2]), "acked_servers is monotone");
    }
}

#[test]
fn detach_rejects() {
    let cases: Vec<(&str, Event)> = vec![
        ("a third server", ev(o(3), 30, detach(U, at(2, 7)))),
        ("unknown standby", ev(o(2), 30, detach(U, at(2, 99)))),
        ("the primary", ev(o(1), 30, detach(U, at(1, 1)))),
        ("newer generation", evg(o(2), 30, 1, detach(U, at(2, 7)))),
    ];
    for (name, e) in cases {
        let before = session(&[at(2, 7)]);
        let after = applied(before.clone(), std::slice::from_ref(&e));
        assert_eq!(after, before, "{name}");
    }
}

// ---- HydraPromote ----

#[test]
fn promote_moves_ownership_and_bumps_the_generation() {
    let s = applied(
        session(&[at(2, 7), at(3, 8)]),
        &[ev(o(1), 30, promote(U, at(2, 7), false))],
    );
    let u = &s.users[&U];
    assert_eq!(u.owner, o(2));
    assert_eq!(u.generation, Generation(1));
    let h = hydra(&s, U);
    assert_eq!(h.primary, at(2, 7));
    assert_eq!(
        h.standbys,
        BTreeMap::from([(at(3, 8), standby(false, 3, 8))]),
        "the old primary is gone; every standby is unacked"
    );
    assert_eq!(h.acked_servers, servers(&[2, 3]));
    assert_eq!(s.hydra_invariants(), Ok(()));
}

#[test]
fn promote_keep_old_keeps_the_old_primary_as_an_unacked_standby() {
    let s = applied(
        session(&[at(2, 7)]),
        &[ev(o(1), 30, promote(U, at(2, 7), true))],
    );
    let h = hydra(&s, U);
    assert_eq!(h.primary, at(2, 7));
    let old = h.standbys[&at(1, 1)].clone();
    assert!(!old.acked);
    assert_eq!(old.since.wall_ms, 1030, "since = the promotion's stamp");
    assert!(!h.standbys[&at(3, 8)].acked);
    assert_eq!(h.standbys.len(), 2);
    assert_eq!(s.hydra_invariants(), Ok(()));
}

#[test]
fn promote_rejects() {
    let cases: Vec<(&str, Event)> = vec![
        (
            "to an unacked standby",
            ev(o(1), 30, promote(U, at(3, 8), false)),
        ),
        ("not the owner", ev(o(2), 30, promote(U, at(2, 7), false))),
        ("unknown standby", ev(o(1), 30, promote(U, at(4, 1), false))),
        ("to the primary", ev(o(1), 30, promote(U, at(1, 1), false))),
        (
            "newer generation",
            evg(o(1), 30, 1, promote(U, at(2, 7), false)),
        ),
    ];
    for (name, e) in cases {
        let before = session(&[at(2, 7)]);
        let after = applied(before.clone(), std::slice::from_ref(&e));
        assert_eq!(after, before, "{name}");
    }
}

#[test]
fn after_a_promotion_only_the_new_owner_acts_with_the_new_generation() {
    let s = applied(
        session(&[at(2, 7)]),
        &[ev(o(1), 30, promote(U, at(2, 7), false))],
    );
    let nick = |n: &str| Payload::NickChange {
        session: U,
        nick: n.into(),
    };
    // The old primary's server, with the old or the new generation: ignored.
    for e in [evg(o(1), 31, 0, nick("x")), evg(o(1), 31, 1, nick("x"))] {
        assert_eq!(applied(s.clone(), &[e]), s);
    }
    // The new owner with the old generation: fenced.
    assert_eq!(applied(s.clone(), &[evg(o(2), 31, 0, nick("x"))]), s);
    let moved = applied(s.clone(), &[evg(o(2), 31, 1, nick("Zed"))]);
    assert_eq!(moved.users[&U].nick, "Zed");
    // The same promotion again is stale.
    assert_eq!(
        applied(s.clone(), &[ev(o(1), 30, promote(U, at(2, 7), false))]),
        s
    );
}

// ---- HydraRekey ----

#[test]
fn rekey_by_the_owner_only() {
    let rekey = Payload::HydraRekey {
        session: U,
        token_hash: [0x22; 32],
    };
    let s = applied(session(&[]), &[ev(o(1), 30, rekey.clone())]);
    assert_eq!(hydra(&s, U).token_hash, [0x22; 32]);
    let before = session(&[]);
    assert_eq!(
        applied(before.clone(), &[ev(o(2), 30, rekey.clone())]),
        before
    );
    assert_eq!(applied(before.clone(), &[evg(o(1), 30, 1, rekey)]), before);
}

// ---- Session-actor events come from the owner's server ----

#[test]
fn session_actor_events_only_from_the_owners_server() {
    let payloads = [
        Payload::NickChange {
            session: U,
            nick: "Zed".into(),
        },
        Payload::UserQuit {
            session: U,
            reason: "bye".into(),
        },
        Payload::ChannelJoin {
            session: U,
            channel: "#c".into(),
            key: None,
        },
    ];
    for p in payloads {
        let before = with_user();
        assert_eq!(
            applied(before.clone(), &[ev(o(2), 9, p.clone())]),
            before,
            "{p:?} from another server"
        );
        assert_ne!(
            applied(before.clone(), &[ev(o(1), 9, p.clone())]),
            before,
            "{p:?} from the owner's server"
        );
    }
}

#[test]
fn quit_from_the_owner_ends_the_whole_session() {
    let s = applied(
        session(&[at(2, 7)]),
        &[ev(
            o(1),
            30,
            Payload::UserQuit {
                session: U,
                reason: "bye".into(),
            },
        )],
    );
    assert!(!s.users.contains_key(&U));
    assert!(s.nicks.is_empty());
}

// ---- ServerRestarted ----

fn restarted(server: u32, old: u64) -> Event {
    ev(
        o(6),
        50,
        Payload::ServerRestarted {
            server: ServerId(server),
            old_incarnation: Incarnation(old),
        },
    )
}

/// The eligible standby server the design's rendezvous hash picks: highest `blake3(session, gen, server)`.
fn rendezvous_pick(sid: SessionId, generation: Generation, candidates: &[u32]) -> ServerId {
    candidates
        .iter()
        .map(|s| ServerId(*s))
        .max_by_key(|s| encoding::canonical_hash(&(sid, generation, *s)))
        .expect("a candidate")
}

#[test]
fn server_restarted_promotes_an_eligible_standby_by_rendezvous_hash() {
    let s = applied(
        as_leaf(session(&[at(2, 7), at(3, 8)]), 1),
        &[restarted(1, 1)],
    );
    let want = rendezvous_pick(U, Generation(0), &[2, 3]);
    let u = &s.users[&U];
    assert_eq!(u.owner.server, want);
    assert_eq!(u.generation, Generation(1));
    let h = hydra(&s, U);
    assert_eq!(h.primary.origin.server, want);
    assert!(h.standbys.values().all(|sb| !sb.acked));
    assert_eq!(h.standbys.len(), 1, "the dead primary is not kept");
    assert_eq!(s.restarted[&ServerId(1)], Incarnation(2));
    assert_eq!(s.hydra_invariants(), Ok(()));
}

#[test]
fn server_restarted_rendezvous_choice_depends_on_the_session() {
    // Over many sessions both candidates get picked: the hash spreads a mass failover.
    let mut picks = BTreeSet::new();
    for i in 0..32u128 {
        let sid = SessionId(0x1000 + i);
        let mut s = as_leaf(configured(), 1);
        add_user(&mut s, sid, &format!("n{i}"), o(1), Some(ACCT));
        let s = applied(
            s,
            &[
                ev(o(1), 1, enable(sid)),
                ev(o(2), 2, attach(sid, at(2, 2))),
                ev(o(3), 3, attach(sid, at(3, 3))),
                ev(o(1), 4, ack(sid, at(2, 2))),
                ev(o(1), 5, ack(sid, at(3, 3))),
                restarted(1, 1),
            ],
        );
        let owner = s.users[&sid].owner.server;
        assert_eq!(owner, rendezvous_pick(sid, Generation(0), &[2, 3]), "{i}");
        picks.insert(owner);
    }
    assert_eq!(picks, servers(&[2, 3]));
}

/// The final rule: a hub's restart ends its sessions as in IRCu, eligible standbys or not; only a
/// resumable session is held as an orphan (resume.md). The dead incarnation's standbys still go.
#[test]
fn server_restarted_of_a_hub_ends_its_sessions() {
    let s = applied(session(&[at(2, 7), at(3, 8)]), &[restarted(1, 1)]);
    assert!(!s.users.contains_key(&U));
    assert!(s.nicks.is_empty());
    // A hub's standby dies with it; the leaf owner's session stays.
    let mut leaf = as_leaf(session(&[at(2, 7)]), 1);
    apply(&mut leaf, &restarted(2, 1));
    assert_eq!(leaf.users[&U].owner, o(1));
    assert!(!hydra(&leaf, U).standbys.contains_key(&at(2, 7)));
}

#[test]
fn server_restarted_without_an_eligible_standby_removes_the_user() {
    for acked in [vec![], vec![at(2, 7)]] {
        // With `at(2, 7)` acked, server 2 restarting too leaves no eligible standby alive.
        let mut s = applied(as_leaf(session(&acked), 1), &[restarted(2, 1)]);
        assert!(
            !hydra(&s, U).standbys.contains_key(&at(2, 7)),
            "a dead standby is dropped"
        );
        apply(&mut s, &restarted(1, 1));
        assert!(!s.users.contains_key(&U), "acked {acked:?}");
    }
}

#[test]
fn server_restarted_of_a_standby_server_keeps_the_session() {
    let s = applied(session(&[at(2, 7)]), &[restarted(2, 1)]);
    let h = hydra(&s, U);
    assert_eq!(s.users[&U].owner, o(1));
    assert_eq!(
        h.standbys.keys().copied().collect::<Vec<_>>(),
        vec![at(3, 8)]
    );
    assert_eq!(h.acked_servers, servers(&[2]));
}

#[test]
fn server_restarted_of_a_newer_incarnation_keeps_everything() {
    let before = session(&[at(2, 7)]);
    let mut after = applied(before.clone(), &[restarted(1, 0)]);
    after.restarted.clear();
    assert_eq!(after, before);
}

// ---- attached (the projection hook) ----

#[test]
fn attached_is_the_owner_or_an_eligible_standby() {
    let s = session(&[at(2, 7)]);
    let u = &s.users[&U];
    assert!(attached(u, &servers(&[1])));
    assert!(attached(u, &servers(&[2])), "eligible standby");
    assert!(!attached(u, &servers(&[3])), "unacked standby");
    assert!(!attached(u, &servers(&[4, 5])));
    let plain = new_user("bob", o(4), None);
    assert!(attached(&plain, &servers(&[4])));
    assert!(!attached(&plain, &servers(&[1, 2, 3])));
}

// ---- The `Partition` step ----

/// A `Partition` to `side`, emitted by its first server.
fn part(side: &[u32]) -> Event {
    ev(
        o(side[0]),
        60,
        Payload::Partition {
            side: servers(side),
            cut: BTreeMap::new(),
        },
    )
}

/// U owned by `owner`, a Hydra session with one standby per `(server, acked)` (attach seq = 10 + server).
fn hydra_on(owner: u32, standbys: &[(u32, bool)]) -> State {
    let mut s = configured();
    add_user(&mut s, U, "alice", o(owner), Some(ACCT));
    let mut events = vec![ev(o(owner), 1, enable(U))];
    for (server, _) in standbys {
        let a = at(*server, 10 + u64::from(*server));
        events.push(ev(o(*server), a.n, attach(U, a)));
    }
    for (i, (server, acked)) in standbys.iter().enumerate() {
        if *acked {
            let a = at(*server, 10 + u64::from(*server));
            events.push(ev(o(owner), 30 + i as u64, ack(U, a)));
        }
    }
    let s = applied(s, &events);
    assert_eq!(hydra(&s, U).standbys.len(), standbys.len());
    assert_eq!(s.hydra_invariants(), Ok(()));
    s
}

/// What the `Partition` step left of U: `None` (removed) or `(owner server, generation, standby servers, acked_servers)`.
type Outcome = Option<(u32, u32, Vec<(u32, bool)>, Vec<u32>)>;

fn outcome(s: &State) -> Outcome {
    let u = s.users.get(&U)?;
    let h = u.hydra.as_ref().expect("still a hydra session");
    Some((
        u.owner.server.0,
        u.generation.0,
        h.standbys
            .iter()
            .map(|(a, sb)| (a.origin.server.0, sb.acked))
            .collect(),
        h.acked_servers.iter().map(|s| s.0).collect(),
    ))
}

/// Every branch of the `Partition` step (hydra.md "Owner-uplink domain"). Hubs 1-3, leaves 4-6; from the whole network a `Partition`
/// is a leaf failure iff its side holds all three hubs, anything else a hub split.
#[test]
fn partition_step_table() {
    let best = |cands: &[u32]| rendezvous_pick(U, Generation(0), cands).0;
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, u32, Vec<(u32, bool)>, Vec<u32>, Outcome)> = vec![
        // Leaf failure, the primary cut off.
        (
            "leaf failure, eligible standby inside: promoted, generation + 1, acked_servers reset",
            4,
            vec![(2, true)],
            vec![1, 2, 3, 5, 6],
            Some((2, 1, vec![], vec![])),
        ),
        (
            "leaf failure, eligible standby on a leaf inside: promoted there",
            4,
            vec![(5, true)],
            vec![1, 2, 3, 5],
            Some((5, 1, vec![], vec![])),
        ),
        (
            "leaf failure, only an unacked standby inside: removed",
            4,
            vec![(2, false)],
            vec![1, 2, 3, 5, 6],
            None,
        ),
        (
            "leaf failure, the eligible standby is cut off too: removed",
            4,
            vec![(5, true)],
            vec![1, 2, 3, 6],
            None,
        ),
        (
            "leaf failure, two eligible inside and one outside: rendezvous among the inside ones, the outside one dropped",
            4,
            vec![(2, true), (3, true), (5, true)],
            vec![1, 2, 3],
            Some((
                best(&[2, 3]),
                1,
                vec![(if best(&[2, 3]) == 2 { 3 } else { 2 }, false)],
                vec![],
            )),
        ),
        (
            "leaf failure, promoted; an unacked standby inside stays (unacked)",
            4,
            vec![(2, true), (3, false)],
            vec![1, 2, 3],
            Some((2, 1, vec![(3, false)], vec![])),
        ),
        // Leaf failure, the primary inside.
        (
            "leaf failure, hub primary: kept, standbys outside dropped, acked_servers reset to the eligible ones",
            1,
            vec![(2, true), (3, true), (4, true)],
            vec![1, 2, 3, 5],
            Some((1, 0, vec![(2, true), (3, true)], vec![2, 3])),
        ),
        (
            "leaf failure, leaf primary, the eligible standby cut off: kept without it, acked_servers empty",
            4,
            vec![(5, true)],
            vec![1, 2, 3, 4],
            Some((4, 0, vec![], vec![])),
        ),
        // Hub split: no migration.
        (
            "hub split, eligible standby inside, primary outside: removed (no migration)",
            4,
            vec![(2, true)],
            vec![2, 3, 5, 6],
            None,
        ),
        (
            "hub split, the far side holds all hubs but one, standby on a leaf: removed",
            4,
            vec![(5, true)],
            vec![1, 2, 5],
            None,
        ),
        (
            "hub split, primary inside with one hub, eligible standby outside: kept, far standby dropped, acked_servers kept",
            4,
            vec![(2, true)],
            vec![1, 4],
            Some((4, 0, vec![], vec![2])),
        ),
        (
            "hub split, hub primary inside, one eligible standby on each side: kept with the near one, acked_servers kept",
            1,
            vec![(3, true), (4, true)],
            vec![1, 2, 4],
            Some((1, 0, vec![(4, true)], vec![3, 4])),
        ),
        (
            "hub split, leaf primary alone without a hub, acked standby outside: kept (the lease suspends it)",
            4,
            vec![(5, true)],
            vec![4],
            Some((4, 0, vec![], vec![5])),
        ),
        (
            "hub split, the whole session on hubless leaves: kept with its standby",
            4,
            vec![(5, true)],
            vec![4, 5],
            Some((4, 0, vec![(5, true)], vec![5])),
        ),
    ];
    for (what, owner, standbys, side, want) in cases {
        let s = applied(hydra_on(owner, &standbys), &[part(&side)]);
        assert_eq!(outcome(&s), want, "{what}");
        assert_eq!(s.hydra_invariants(), Ok(()), "{what}");
        if want.is_none() {
            assert!(!s.nicks.values().any(|sid| *sid == U), "{what}: nick freed");
        }
    }
}

/// `leaf_failure` measures against the hubs of the current side: the whole network's at first, the branch's after a
/// `Partition`. Roles come from the signed config, not from vote weights.
#[test]
fn leaf_failure_is_relative_to_the_current_sides_hubs() {
    let s = configured();
    assert!(leaf_failure(&s, &servers(&[1, 2, 3])));
    assert!(leaf_failure(&s, &servers(&[1, 2, 3, 4, 5])));
    assert!(!leaf_failure(&s, &servers(&[1, 2, 4, 5, 6])));
    assert!(!leaf_failure(&s, &servers(&[4, 5, 6])));
    let s = applied(s, &[part(&[1, 2, 4, 5])]);
    assert_eq!(current_side(&s), servers(&[1, 2, 4, 5]));
    assert_eq!(hubs_of(&s, &current_side(&s)), servers(&[1, 2]));
    assert!(leaf_failure(&s, &servers(&[1, 2, 5])));
    assert!(!leaf_failure(&s, &servers(&[1, 4, 5])));
    // A side without hubs never has a leaf failure (nothing to migrate to with a lease).
    let s = applied(s, &[part(&[4, 5])]);
    assert!(!leaf_failure(&s, &servers(&[5])));
    // Vote weights do not matter: a hub with no votes is still a hub, a leaf with votes still a leaf.
    let mut s = configured();
    for m in &mut s.network.as_mut().expect("config").members {
        m.votes = if m.id.0 == 4 { 5 } else { 0 };
    }
    assert!(leaf_failure(&s, &servers(&[1, 2, 3])));
    assert!(!leaf_failure(&s, &servers(&[1, 2, 4, 5, 6])));
    // No config, no leaf failure.
    let mut s = configured();
    s.network = None;
    assert!(!leaf_failure(&s, &servers(&[1, 2, 3])));
}

/// Nested: a hub split keeps the session on the primary's side; a later leaf failure inside that side (every hub of
/// the side kept) does not hold the session's whole hub domain, so it removes the session there instead of
/// promoting (hydra.md "Owner-uplink domain"; the final rule promoted here). The far side of the first split
/// removed it and has nothing to promote later.
#[test]
fn partition_hub_split_then_leaf_failure_does_not_migrate() {
    let s = applied(hydra_on(4, &[(5, true)]), &[part(&[1, 2, 4, 5])]);
    assert_eq!(outcome(&s), Some((4, 0, vec![(5, true)], vec![5])));
    let s = applied(s, &[part(&[1, 2, 5])]);
    assert!(!s.users.contains_key(&U));
    let far = applied(hydra_on(4, &[(5, true)]), &[part(&[3, 6])]);
    assert!(!far.users.contains_key(&U));
}

/// Nested hub splits: each keeps the session with its primary and removes it elsewhere, never migrating.
#[test]
fn partition_nested_hub_splits_never_migrate() {
    let base = applied(hydra_on(4, &[(2, true), (5, true)]), &[part(&[1, 2, 4, 5])]);
    // 1 and 2 split; the primary goes with 1.
    let owner = applied(base.clone(), &[part(&[1, 4])]);
    assert_eq!(outcome(&owner), Some((4, 0, vec![], vec![2, 5])));
    let far = applied(base, &[part(&[2, 5])]);
    assert!(!far.users.contains_key(&U));
    // Later, a leaf failure on the primary's side has no standby left there: it is removed there too (no orphan
    // without a resume token).
    let cut = applied(owner.clone(), &[part(&[1])]);
    assert!(!cut.users.contains_key(&U));
}

/// A dead hub is a hub split, and it stays in the session's domain: a later leaf failure inside the remaining side
/// does not promote (until the operators remove the dead hub from the config, see
/// `config_changes_shrink_the_domain_only_while_whole`).
#[test]
fn partition_dead_hub_then_leaf_failure_does_not_migrate() {
    let s = applied(hydra_on(4, &[(1, true)]), &[part(&[1, 2, 4, 5, 6])]);
    assert_eq!(outcome(&s), Some((4, 0, vec![(1, true)], vec![1])));
    let s = applied(s, &[part(&[1, 2, 5, 6])]);
    assert!(!s.users.contains_key(&U));
}

/// A hubless side keeps the session but never migrates it, even when it splits again.
#[test]
fn partition_hubless_side_never_migrates() {
    let s = applied(hydra_on(4, &[(5, true)]), &[part(&[4, 5])]);
    let s5 = applied(s.clone(), &[part(&[5])]);
    assert!(!s5.users.contains_key(&U));
    let s4 = applied(s, &[part(&[4])]);
    assert_eq!(outcome(&s4), Some((4, 0, vec![], vec![5])));
}

/// `acked_servers` is monotone in apply: a standby acked and then detached still counts. A hub split keeps it; a leaf
/// failure resets it to the eligible standbys left (no other side of that split can promote).
#[test]
fn partition_resets_acked_servers_only_after_a_leaf_failure() {
    let s = applied(
        hydra_on(4, &[(2, true), (5, true)]),
        &[ev(o(4), 40, detach(U, at(2, 12)))],
    );
    assert_eq!(hydra(&s, U).acked_servers, servers(&[2, 5]));
    let split = applied(s.clone(), &[part(&[1, 4, 5])]);
    assert_eq!(outcome(&split), Some((4, 0, vec![(5, true)], vec![2, 5])));
    let leaf = applied(s, &[part(&[1, 2, 3, 4, 5])]);
    assert_eq!(outcome(&leaf), Some((4, 0, vec![(5, true)], vec![5])));
}

/// No network config means no roles: nothing is a leaf failure, so a session never migrates through a `Partition`;
/// its primary's side keeps it.
#[test]
fn partition_without_a_network_config_never_promotes() {
    let mut base = hydra_on(4, &[(2, true)]);
    base.network = None;
    assert!(
        !applied(base.clone(), &[part(&[1, 2, 3, 5, 6])])
            .users
            .contains_key(&U)
    );
    assert!(applied(base, &[part(&[4])]).users.contains_key(&U));
}

/// For every 2-way cut of the six servers: at most one side promotes; the primary's side keeps the session unless
/// the other side promoted, and then the primary's side holds no hub (its lease cannot hold); a side without the
/// primary that does not promote removes it.
#[test]
fn partition_two_sides_never_both_run_the_session() {
    for owner in [1, 4] {
        let base = hydra_on(owner, &[(2, true), (5, true)]);
        for mask in 1u32..(1 << 6) - 1 {
            let a: Vec<u32> = (1..=6).filter(|i| mask & (1 << (i - 1)) != 0).collect();
            let b: Vec<u32> = (1..=6).filter(|i| mask & (1 << (i - 1)) == 0).collect();
            let results: Vec<(Vec<u32>, State)> = [&a, &b]
                .iter()
                .map(|side| ((*side).clone(), applied(base.clone(), &[part(side)])))
                .collect();
            let promoted = results
                .iter()
                .filter(|(_, s)| s.users.get(&U).is_some_and(|u| u.generation.0 == 1))
                .count();
            assert!(promoted <= 1, "owner {owner}: {a:?} | {b:?}");
            // Sides whose holder of the session could accept: its owner is a hub of the side, or the side has a hub
            // to confirm a leaf owner's lease.
            let running = results
                .iter()
                .filter(|(side, s)| {
                    s.users.contains_key(&U) && hubs_of(s, &servers(side)).iter().next().is_some()
                })
                .count();
            assert!(running <= 1, "owner {owner}: {a:?} | {b:?}");
            for (side, s) in &results {
                if side.contains(&owner) {
                    assert!(s.users.contains_key(&U), "owner side keeps: {side:?}");
                }
            }
        }
    }
}

/// Operator classes (supersedes the `+O` rule): a Partition promotion keeps an operator's grant, its scope
/// included.
#[test]
fn partition_promotion_keeps_the_oper_grant() {
    let mut s = hydra_on(4, &[(2, true)]);
    let grant = scoped_grant();
    s.users.get_mut(&U).expect("U").oper = Some(grant.clone());
    let s = applied(s, &[part(&[1, 2, 3])]);
    assert_eq!(s.users[&U].owner, o(2), "promoted");
    assert_eq!(s.users[&U].oper, Some(grant));
}

/// An `OPER` grant on server 1 scoped to server 1.
fn scoped_grant() -> ircu3_core::oper::OperGrant {
    ircu3_core::oper::OperGrant::Oper {
        class: "oper".into(),
        scope: Some(ircu3_core::oper::OperScope::Servers(vec![ServerId(1)])),
        entry: "admin".into(),
        node: ServerId(1),
    }
}

// ---- Merge ----

fn side_state(s: &State, side: &[u32]) -> SideState {
    let mut s = s.clone();
    s.side = Some(servers(side));
    SideState { state: s }
}

#[test]
fn merge_higher_generation_wins_the_whole_record() {
    // Side A kept the old primary on 1 (generation 0) and got a nick change there (later nick_ts); side B promoted
    // the standby on 2 (generation 1).
    let base = session(&[at(2, 7)]);
    let a = applied(
        base.clone(),
        &[ev(
            o(1),
            90,
            Payload::NickChange {
                session: U,
                nick: "late".into(),
            },
        )],
    );
    let b = applied(base, &[ev(o(1), 30, promote(U, at(2, 7), true))]);
    let out = merge_sides(&[side_state(&a, &[1, 3]), side_state(&b, &[2, 4])]);
    let u = &out.state.users[&U];
    assert_eq!(u.generation, Generation(1));
    assert_eq!(u.owner, o(2));
    assert_eq!(
        u.nick, "alice",
        "the newer nick_ts of the losing record does not count"
    );
    assert_eq!(u.hydra, b.users[&U].hydra);
    assert_eq!(out.hydra_merge_conflict, 0);
    assert_eq!(out.state.hydra_invariants(), Ok(()));
}

#[test]
fn merge_equal_generation_keeps_the_existing_rule_and_counts_a_conflict() {
    let base = session(&[at(2, 7)]);
    let a = applied(
        base.clone(),
        &[ev(
            o(1),
            90,
            Payload::NickChange {
                session: U,
                nick: "later".into(),
            },
        )],
    );
    let b = applied(base.clone(), &[ev(o(2), 30, detach(U, at(2, 7)))]);
    let out = merge_sides(&[side_state(&a, &[1, 3]), side_state(&b, &[2, 4])]);
    // Existing rule: the record with the later nick_ts.
    assert_eq!(out.state.users[&U].nick, "later");
    assert_eq!(out.state.users[&U].hydra, a.users[&U].hydra);
    assert_eq!(out.hydra_merge_conflict, 1);
    // Identical records are no conflict.
    let same = merge_sides(&[side_state(&base, &[1, 3]), side_state(&base, &[2, 4])]);
    assert_eq!(same.hydra_merge_conflict, 0);
}

#[test]
fn merge_nick_collision_kill_ends_the_whole_session() {
    let a = session(&[at(2, 7)]);
    let mut b = configured();
    // Same nick, different user@host, older nick_ts: U loses (m_nick.c 446-497).
    let mut other = new_user("alice", o(4), None);
    other.ident = "other".into();
    other.nick_ts = Stamp::ZERO;
    let mut a = a;
    a.users.get_mut(&U).expect("U").nick_ts = Stamp {
        wall_ms: 5_000,
        counter: 0,
        server: ServerId(1),
        incarnation: Incarnation(1),
    };
    b.users.insert(V, other);
    b.nicks.insert("alice".into(), V);
    let out = merge_sides(&[side_state(&a, &[1, 2, 3]), side_state(&b, &[4])]);
    assert_eq!(
        out.kills,
        BTreeMap::from([(U, KillReason::OverruledByOlderNick)])
    );
    assert!(!out.state.users.contains_key(&U));
    assert!(
        out.state.users.values().all(|u| u.hydra.is_none()),
        "no attachment of the session survives"
    );
}

/// Split histories: the cut-off leaf keeps its primary (a hub split from its side; its lease cannot hold without a
/// hub), the hubs' side promotes the eligible standby (a leaf failure); the merge keeps the promoted record (higher
/// generation), whichever side order.
#[test]
fn merge_after_a_partition_promotion_keeps_the_promoted_session() {
    let base = hydra_on(4, &[(2, true)]);
    let cut = applied(base.clone(), &[part(&[4])]);
    let rest = applied(base, &[part(&[1, 2, 3, 5, 6])]);
    assert_eq!(outcome(&cut), Some((4, 0, vec![], vec![2])));
    let a = merge_sides(&[side_state(&cut, &[4]), side_state(&rest, &[1, 2, 3, 5, 6])]);
    let b = merge_sides(&[side_state(&rest, &[1, 2, 3, 5, 6]), side_state(&cut, &[4])]);
    assert_eq!(a, b);
    let u = &a.state.users[&U];
    assert_eq!((u.owner, u.generation), (o(2), Generation(1)));
    assert_eq!(u.hydra, rest.users[&U].hydra);
    assert_eq!(a.hydra_merge_conflict, 0);
    assert_eq!(a.state.hydra_invariants(), Ok(()));
}

/// The hubs' side kept the primary and dropped the far standby; the far side removed the session: the merge keeps
/// the primary's record without the far standby.
#[test]
fn merge_after_a_leaf_failure_kept_the_primary() {
    let base = hydra_on(1, &[(4, true)]);
    let keep = applied(base.clone(), &[part(&[1, 2, 3])]);
    let far = applied(base, &[part(&[4, 5, 6])]);
    assert!(!far.users.contains_key(&U));
    let out = merge_sides(&[side_state(&keep, &[1, 2, 3]), side_state(&far, &[4, 5, 6])]);
    assert_eq!(outcome(&out.state), Some((1, 0, vec![], vec![])));
}

/// A 3-way hub split: the primary's side kept the session (no migration), the others removed it as split users; the
/// heal brings it back whole (one-sided union), whichever side order.
#[test]
fn merge_after_a_hub_split_brings_the_session_back() {
    let base = hydra_on(4, &[(5, true)]);
    let sides: Vec<SideState> = [vec![1, 4], vec![2, 5], vec![3, 6]]
        .iter()
        .map(|side| side_state(&applied(base.clone(), &[part(side)]), side))
        .collect();
    assert!(!sides[1].state.users.contains_key(&U));
    let out = merge_sides(&sides);
    assert_eq!(outcome(&out.state), Some((4, 0, vec![], vec![5])));
    assert_eq!(out.state.nicks.get("alice"), Some(&U));
    assert_eq!(out.hydra_merge_conflict, 0);
    let mut reversed = sides.clone();
    reversed.reverse();
    assert_eq!(merge_sides(&reversed), out);
}

/// Carried item: one side still holds the session owned by an incarnation the other side saw restart. With an
/// eligible standby on a live member the merge promotes it (as `ServerRestarted` would have), else the session goes.
#[test]
fn merge_promotes_when_the_other_side_saw_the_owner_restart() {
    let held = hydra_on(4, &[(2, true), (3, true)]);
    let mut restarted_side = configured();
    restarted_side.restarted.insert(ServerId(4), Incarnation(2));
    let out = merge_sides(&[
        side_state(&held, &[1, 2, 3, 4]),
        side_state(&restarted_side, &[5, 6]),
    ]);
    let want = rendezvous_pick(U, Generation(0), &[2, 3]);
    let u = &out.state.users[&U];
    assert_eq!((u.owner.server, u.generation), (want, Generation(1)));
    let h = u.hydra.as_ref().expect("hydra");
    assert_eq!(h.primary.origin.server, want);
    assert_eq!(h.standbys.len(), 1, "the dead primary is not kept");
    assert!(h.standbys.values().all(|sb| !sb.acked));
    assert_eq!(out.state.hydra_invariants(), Ok(()));
    let again = merge_sides(&[
        side_state(&restarted_side, &[5, 6]),
        side_state(&held, &[1, 2, 3, 4]),
    ]);
    assert_eq!(again, out, "independent of the side order");

    // A hub owner's restart ends the session instead (the restarting side removed it): no promotion at the merge.
    let hub_owned = hydra_on(1, &[(2, true), (3, true)]);
    let mut hub_restarted = configured();
    hub_restarted.restarted.insert(ServerId(1), Incarnation(2));
    let out = merge_sides(&[
        side_state(&hub_owned, &[1, 2, 3, 4]),
        side_state(&hub_restarted, &[5, 6]),
    ]);
    assert!(!out.state.users.contains_key(&U));

    // Unacked standbys only, or the eligible standby's server restarted too: the session goes, as before.
    let unacked = hydra_on(4, &[(2, false)]);
    let out = merge_sides(&[
        side_state(&unacked, &[1, 2, 3, 4]),
        side_state(&restarted_side, &[5, 6]),
    ]);
    assert!(!out.state.users.contains_key(&U));
    let mut both = restarted_side.clone();
    both.restarted.insert(ServerId(2), Incarnation(2));
    let only2 = hydra_on(4, &[(2, true)]);
    let out = merge_sides(&[
        side_state(&only2, &[1, 2, 3, 4]),
        side_state(&both, &[5, 6]),
    ]);
    assert!(!out.state.users.contains_key(&U));
}

/// The restarting side normally promoted already: its record (generation 1) and the other side's record promoted at
/// the merge name the same standby, and one session results.
#[test]
fn merge_promotion_agrees_with_the_restarting_sides_promotion() {
    let base = hydra_on(4, &[(2, true)]);
    let promoted = applied(base.clone(), &[restarted(4, 1)]);
    assert_eq!(promoted.users[&U].owner, o(2));
    let out = merge_sides(&[
        side_state(&base, &[1, 4]),
        side_state(&promoted, &[2, 3, 5, 6]),
    ]);
    let u = &out.state.users[&U];
    assert_eq!((u.owner, u.generation), (o(2), Generation(1)));
    assert_eq!(out.state.users.len(), 1);
    assert_eq!(out.state.hydra_invariants(), Ok(()));
}

// ---- Owner-uplink domain (hydra.md "Owner-uplink domain") ----

fn domain(s: &State) -> BTreeSet<ServerId> {
    hydra(s, U).domain.clone()
}

/// `s` with U's hub domain set to `hubs` (as a config change while whole would leave it).
fn with_domain(mut s: State, hubs: &[u32]) -> State {
    s.users
        .get_mut(&U)
        .and_then(|u| u.hydra.as_mut())
        .expect("hydra")
        .domain = servers(hubs);
    s
}

/// A signed network config `version` (the fixture's, changed by `f`), applied by an event of server `by`.
fn reconfig(s: State, by: u32, version: u64, f: impl FnOnce(&mut NetConfig)) -> State {
    let mut c = config();
    c.version = version;
    f(&mut c);
    let signature = c.sign(&[7; 32]);
    let e = ev(
        o(by),
        70 + version,
        Payload::NetworkConfig {
            config: c.clone(),
            signature,
            votes: 3,
        },
    );
    let s = applied(s, &[e]);
    assert_eq!(s.network.as_ref().map(|n| n.version), Some(version));
    s
}

fn drop_member(c: &mut NetConfig, id: u32) {
    c.members.retain(|m| m.id != ServerId(id));
}

fn set_role(c: &mut NetConfig, id: u32, role: NetRole) {
    for m in &mut c.members {
        if m.id == ServerId(id) {
            m.role = role;
        }
    }
}

/// `HydraEnable` stores the uplinks the owner's server declared as the domain, as given: on a split side as on the
/// whole network, and the same on two branches whose configs differ (one made server 2 a leaf, the other added hub
/// 6), since apply never recomputes it from the config.
#[test]
fn enable_stores_the_declared_uplinks_as_given() {
    let enabled = |s: State, uplinks: &[u32]| {
        let mut s = s;
        add_user(&mut s, U, "alice", o(4), Some(ACCT));
        applied(s, &[ev(o(4), 1, enable_up(U, uplinks))])
    };
    assert_eq!(domain(&enabled(configured(), &[1, 2])), servers(&[1, 2]));
    let split = enabled(applied(configured(), &[part(&[1, 2, 4, 5])]), &[1]);
    assert_eq!(domain(&split), servers(&[1]));
    assert!(is_whole(&configured()));
    assert!(!is_whole(&split));
    assert_eq!(config_hubs(&split), servers(&[1, 2, 3]));
    // Carried data: two branches with different configs apply the same event to the same domain.
    let a = enabled(
        reconfig(configured(), 1, 2, |c| set_role(c, 2, NetRole::Leaf)),
        &[1, 2],
    );
    let b = enabled(
        reconfig(configured(), 1, 2, |c| set_role(c, 6, NetRole::Hub)),
        &[1, 2],
    );
    assert_eq!(domain(&a), servers(&[1, 2]));
    assert_eq!(domain(&a), domain(&b));
}

/// A standby keeps the uplinks its server declared in `HydraAttach`, as given; a former primary kept by a handoff has
/// none (promoting it back inherits the domain).
#[test]
fn attach_keeps_the_standbys_declared_uplinks() {
    let s = hydra_up(4, &[1], &[(5, true, &[2, 3]), (6, false, &[])]);
    let h = hydra(&s, U);
    assert_eq!(h.standbys[&at(5, 15)].uplinks, servers(&[2, 3]));
    assert_eq!(h.standbys[&at(6, 16)].uplinks, servers(&[]));
    let s = applied(s, &[ev(o(4), 50, promote(U, at(5, 15), true))]);
    assert_eq!(hydra(&s, U).standbys[&at(4, 1)].uplinks, servers(&[]));
}

/// U owned by leaf `owner` declaring `uplinks`, with one standby per `(server, acked, uplinks)` (attach seq = 10 +
/// server).
fn hydra_up(owner: u32, uplinks: &[u32], standbys: &[(u32, bool, &[u32])]) -> State {
    let mut s = configured();
    add_user(&mut s, U, "alice", o(owner), Some(ACCT));
    let mut events = vec![ev(o(owner), 1, enable_up(U, uplinks))];
    for (server, _, up) in standbys {
        let a = at(*server, 10 + u64::from(*server));
        events.push(ev(o(*server), a.n, attach_up(U, a, up)));
    }
    for (i, (server, acked, _)) in standbys.iter().enumerate() {
        if *acked {
            let a = at(*server, 10 + u64::from(*server));
            events.push(ev(o(owner), 30 + i as u64, ack(U, a)));
        }
    }
    let s = applied(s, &events);
    assert_eq!(s.hydra_invariants(), Ok(()));
    s
}

/// Derive or inherit (hydra.md "Owner-uplink domain"): the version a promotion creates takes the target standby's
/// declared uplinks (if any) only when the current domain lies wholly on the current side at that event; otherwise
/// it inherits. Owner leaf 4 declares {1}; standby 5 declares {2} (or nothing).
#[test]
fn promotions_derive_or_inherit_the_domain() {
    let base = hydra_up(4, &[1], &[(5, true, &[2])]);
    let bare = hydra_up(4, &[1], &[(5, true, &[])]);
    let handoff = |s: &State| applied(s.clone(), &[ev(o(4), 50, promote(U, at(5, 15), false))]);
    let restart = |s: &State| applied(s.clone(), &[restarted(4, 1)]);
    let mut restarted_side = configured();
    restarted_side.restarted.insert(ServerId(4), Incarnation(2));
    let merged = |s: &State, side: &[u32], rest: &[u32]| {
        merge_sides(&[side_state(s, side), side_state(&restarted_side, rest)]).state
    };
    // h3 split off: D = {1} still on the side.
    let h3_off = applied(base.clone(), &[part(&[1, 2, 4, 5, 6])]);
    // h1 split off: D = {1} cut off.
    let h1_off = applied(base.clone(), &[part(&[2, 3, 4, 5, 6])]);
    assert_eq!(
        h1_off.users[&U].owner,
        o(4),
        "a hub split keeps the session"
    );
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, State, (u32, u32, BTreeSet<ServerId>))> = vec![
        (
            "leaf failure, whole network: derived",
            applied(base.clone(), &[part(&[1, 2, 3, 5])]),
            (5, 1, servers(&[2])),
        ),
        (
            "leaf failure, standby without uplinks: inherited",
            applied(bare.clone(), &[part(&[1, 2, 3, 5])]),
            (5, 1, servers(&[1])),
        ),
        (
            "leaf failure after h3 split off (D on the side): derived",
            applied(h3_off.clone(), &[part(&[1, 2, 5, 6])]),
            (5, 1, servers(&[2])),
        ),
        (
            "handoff, whole network: derived",
            handoff(&base),
            (5, 1, servers(&[2])),
        ),
        (
            "handoff, standby without uplinks: inherited",
            handoff(&bare),
            (5, 1, servers(&[1])),
        ),
        (
            "handoff during a split keeping D: derived",
            handoff(&h3_off),
            (5, 1, servers(&[2])),
        ),
        (
            "handoff during a split cutting a hub of D: inherited",
            handoff(&h1_off),
            (5, 1, servers(&[1])),
        ),
        (
            "leaf restart, whole network: derived",
            restart(&base),
            (5, 1, servers(&[2])),
        ),
        (
            "leaf restart during a split cutting a hub of D: inherited",
            restart(&h1_off),
            (5, 1, servers(&[1])),
        ),
        (
            "merge-time promotion, merged side whole: derived",
            merged(&base, &[1, 2, 4, 5], &[3, 6]),
            (5, 1, servers(&[2])),
        ),
        (
            "merge-time promotion, merged side without hub 1: inherited",
            merged(
                &applied(base.clone(), &[part(&[2, 4, 5])]),
                &[2, 4, 5],
                &[3, 6],
            ),
            (5, 1, servers(&[1])),
        ),
    ];
    for (name, s, (owner, generation, d)) in cases {
        let u = &s.users[&U];
        assert_eq!(
            (u.owner.server.0, u.generation.0, domain(&s)),
            (owner, generation, d),
            "{name}"
        );
        assert_eq!(s.hydra_invariants(), Ok(()), "{name}");
    }
    // `next_domain` itself: a domain lying on the side with a target declaring uplinks.
    let h = hydra(&base, U);
    assert_eq!(next_domain(h, &at(5, 15), &servers(&[1, 5])), servers(&[2]));
    assert_eq!(next_domain(h, &at(5, 15), &servers(&[2, 5])), servers(&[1]));
    assert_eq!(
        next_domain(h, &at(6, 9), &servers(&[1, 5])),
        servers(&[1]),
        "unknown target"
    );
}

/// The owner-uplink domain at a `Partition` (hydra.md "Owner-uplink domain"): leaf owner 4 declares only hub 1. Hub 3
/// split off, then 4 cut off: the side holds D = {1}, so the session migrates (to 5, D := 5's uplinks {2}). Hub 1
/// split off, then 4 cut off: no side holds D, nothing migrates until the heal. A dead hub 1 blocks migration until a
/// config removes hub 1 while whole (the domain left empty takes the config's hubs, the parked rule).
#[test]
fn partition_measures_the_owners_declared_uplinks() {
    let base = hydra_up(4, &[1], &[(5, true, &[2])]);
    let s = applied(base.clone(), &[part(&[1, 2, 4, 5, 6]), part(&[1, 2, 5, 6])]);
    assert_eq!(outcome(&s), Some((5, 1, vec![], vec![])));
    assert_eq!(domain(&s), servers(&[2]));
    let s = applied(base.clone(), &[part(&[2, 3, 4, 5, 6])]);
    assert_eq!(outcome(&s), Some((4, 0, vec![(5, true)], vec![5])));
    let s = applied(s, &[part(&[2, 3, 5, 6])]);
    assert!(
        !s.users.contains_key(&U),
        "removed as a split user, not promoted"
    );
    // The side keeping the owner after h1 left: kept, D unchanged.
    let lone = applied(base.clone(), &[part(&[2, 3, 4, 5, 6]), part(&[4])]);
    assert_eq!(outcome(&lone), Some((4, 0, vec![], vec![5])));
    assert_eq!(domain(&lone), servers(&[1]));
    // A dead hub 1 (a hub split for the session) blocks; removing it from the config while whole frees it.
    let dead = applied(base, &[part(&[2, 3, 4, 5, 6])]);
    let dead = reconfig(dead, 2, 2, |c| drop_member(c, 1));
    assert!(is_whole(&dead));
    assert_eq!(
        domain(&dead),
        servers(&[2, 3]),
        "left empty: the config's hubs"
    );
    let s = applied(dead, &[part(&[2, 3, 5, 6])]);
    assert_eq!(outcome(&s), Some((5, 1, vec![], vec![])));
    assert_eq!(domain(&s), servers(&[2]));
}

/// A hub split keeps the domain on the primary's side; a later leaf failure there, relative to the side's own hubs,
/// does not hold the whole domain and so removes the session instead of promoting (the final rule used to promote).
/// The same for a dead hub. Only a side holding the whole domain promotes.
#[test]
fn hub_split_keeps_the_domain_and_a_later_partial_side_does_not_promote() {
    let s = applied(hydra_on(4, &[(5, true)]), &[part(&[1, 2, 4, 5])]);
    assert_eq!(outcome(&s), Some((4, 0, vec![(5, true)], vec![5])));
    assert_eq!(domain(&s), servers(&[1, 2, 3]));
    assert!(!domain_failure(&s.users[&U], &servers(&[1, 2, 5])));
    let cut = applied(s.clone(), &[part(&[1, 2, 5])]);
    assert!(!cut.users.contains_key(&U), "removed, not promoted");
    let lone = applied(s, &[part(&[4])]);
    assert_eq!(outcome(&lone), Some((4, 0, vec![], vec![5])));
    assert_eq!(domain(&lone), servers(&[1, 2, 3]));
    // A dead hub: the same.
    let s = applied(hydra_on(4, &[(1, true)]), &[part(&[1, 2, 4, 5, 6])]);
    let cut = applied(s, &[part(&[1, 2, 5, 6])]);
    assert!(!cut.users.contains_key(&U));
    // A leaf failure from the whole network holds the whole domain and promotes; the new domain is 5's uplinks.
    let s = applied(hydra_on(4, &[(5, true)]), &[part(&[1, 2, 3, 5])]);
    assert_eq!(outcome(&s), Some((5, 1, vec![], vec![])));
    assert_eq!(domain(&s), servers(&[1, 2, 3]));
}

/// Residual case (a) of the final rule in core terms: two sibling `Partition`s of one hub split both list the leaf
/// owner 4 ({1 2 4 5} and {3 4}); both keep the session with the whole domain. The first lineage later cuts 4 off:
/// a leaf failure relative to its hubs 1 and 2, but not for the session (hub 3 is outside), so it does not promote
/// while 4 may hold its lease through hub 3 on the other branch.
#[test]
fn double_membership_never_lets_a_sibling_lineage_promote() {
    let base = hydra_on(4, &[(5, true)]);
    let big = applied(base.clone(), &[part(&[1, 2, 4, 5])]);
    let small = applied(base, &[part(&[3, 4])]);
    assert_eq!(domain(&big), servers(&[1, 2, 3]));
    assert_eq!(domain(&small), servers(&[1, 2, 3]));
    assert_eq!(small.users[&U].owner, o(4));
    let later = applied(big, &[part(&[1, 2, 5])]);
    assert!(!later.users.contains_key(&U));
}

/// Residual case (b) in core terms: the cut-off leaf owner 4 merges with the far side of an earlier hub split (hub 3,
/// which removed the session). The one-sided union restores 4's record with its whole domain; the side that cut 4 off
/// did not promote (it lacked hub 3), so 4 is the only owner.
#[test]
fn partial_merge_with_a_far_hub_restores_the_only_owner() {
    let base = hydra_on(4, &[(5, true)]);
    let big = applied(base.clone(), &[part(&[1, 2, 4, 5])]);
    let far = applied(base, &[part(&[3, 6])]);
    assert!(!far.users.contains_key(&U));
    let cut = applied(big.clone(), &[part(&[1, 2, 5])]);
    assert!(!cut.users.contains_key(&U), "the big side did not promote");
    let lone = applied(big, &[part(&[4])]);
    let out = merge_sides(&[side_state(&lone, &[4]), side_state(&far, &[3, 6])]);
    let u = &out.state.users[&U];
    assert_eq!((u.owner, u.generation), (o(4), Generation(0)));
    assert_eq!(domain(&out.state), servers(&[1, 2, 3]));
}

/// The domain is per session: one whose domain lost hub 3 (a config dropped it while whole) is promoted by a
/// `Partition` to {1 2 5}, a hub split for the network, while a session with the full domain is removed there.
#[test]
fn domain_failure_is_per_session() {
    let small = with_domain(hydra_on(4, &[(5, true)]), &[1, 2]);
    let s = applied(small, &[part(&[1, 2, 5])]);
    assert_eq!(outcome(&s), Some((5, 1, vec![], vec![])));
    assert_eq!(
        domain(&s),
        servers(&[1, 2, 3]),
        "the new owner's declared uplinks"
    );
    let full = applied(hydra_on(4, &[(5, true)]), &[part(&[1, 2, 5])]);
    assert!(!full.users.contains_key(&U));
    // An empty domain (no hubs at all) never migrates through a `Partition`.
    let none = with_domain(hydra_on(4, &[(5, true)]), &[]);
    assert!(!domain_failure(&none.users[&U], &servers(&[1, 2, 3, 5])));
    assert!(!applied(none, &[part(&[1, 2, 3, 5])]).users.contains_key(&U));
}

/// Every promotion inherits the domain while it does not lie on the side (here: hub 3 of D = {1 2 3} split off), and
/// a side's hubs never enter it: a voluntary handoff, `ServerRestarted` and a merge-time promotion.
#[test]
fn promotions_during_a_split_inherit_the_domain() {
    let base = applied(
        hydra_up(4, &[1, 2, 3], &[(5, true, &[1])]),
        &[part(&[1, 2, 4, 5])],
    );
    let handoff = applied(base.clone(), &[ev(o(4), 50, promote(U, at(5, 15), true))]);
    assert_eq!(handoff.users[&U].owner, o(5));
    assert_eq!(domain(&handoff), servers(&[1, 2, 3]));
    let restart = applied(base.clone(), &[restarted(4, 1)]);
    assert_eq!(restart.users[&U].owner, o(5));
    assert_eq!(domain(&restart), servers(&[1, 2, 3]));
    let mut restarted_side = applied(configured(), &[part(&[6])]);
    restarted_side.restarted.insert(ServerId(4), Incarnation(2));
    let out = merge_sides(&[
        side_state(&base, &[1, 2, 4, 5]),
        side_state(&restarted_side, &[6]),
    ]);
    let u = &out.state.users[&U];
    assert_eq!(u.owner, o(5));
    assert_eq!(u.hydra.as_ref().expect("hydra").domain, servers(&[1, 2, 3]));
}

/// Network config changes: a new hub (or a leaf made a hub) never joins an existing domain; a hub dropped (removed,
/// or made a leaf) leaves it while the branch is whole; while split the domain keeps it (so no side can hold the
/// domain, nothing migrates) until the `Merge` that makes the branch whole. A domain left without any hub takes the
/// config's hubs. A session enabled later takes the new hubs.
#[test]
fn config_changes_shrink_the_domain_only_while_whole() {
    let base = hydra_on(4, &[(5, true)]);
    // Whole: added hubs stay out, dropped hubs leave.
    let added = reconfig(base.clone(), 1, 2, |c| set_role(c, 6, NetRole::Hub));
    assert_eq!(domain(&added), servers(&[1, 2, 3]));
    let removed = reconfig(base.clone(), 1, 2, |c| drop_member(c, 3));
    assert_eq!(domain(&removed), servers(&[1, 2]));
    let demoted = reconfig(base.clone(), 1, 2, |c| set_role(c, 3, NetRole::Leaf));
    assert_eq!(domain(&demoted), servers(&[1, 2]));
    // Every hub of the domain dropped: the config's hubs.
    let replaced = reconfig(base.clone(), 4, 2, |c| {
        for id in 1..=3 {
            set_role(c, id, NetRole::Leaf);
        }
        set_role(c, 6, NetRole::Hub);
    });
    assert_eq!(domain(&replaced), servers(&[6]));
    // A dead hub removed: the side {1 2 4 5 6} is whole under the new config, so the domain shrinks and a leaf failure
    // migrates again.
    let dead = applied(base.clone(), &[part(&[1, 2, 4, 5, 6])]);
    let dead = reconfig(dead, 1, 2, |c| drop_member(c, 3));
    assert_eq!(domain(&dead), servers(&[1, 2]));
    let s = applied(dead, &[part(&[1, 2, 5, 6])]);
    assert_eq!(outcome(&s), Some((5, 1, vec![], vec![])));
    // Removed while split (6 is on no side of this branch): the domain keeps 3, so nothing migrates.
    let split = applied(base, &[part(&[1, 2, 4, 5])]);
    let split = reconfig(split, 1, 2, |c| drop_member(c, 3));
    assert_eq!(domain(&split), servers(&[1, 2, 3]));
    assert!(
        !applied(split.clone(), &[part(&[1, 2, 5])])
            .users
            .contains_key(&U)
    );
    // The Merge that makes the branch whole drops it.
    let other = applied(configured(), &[part(&[6])]);
    let out = merge_sides(&[side_state(&split, &[1, 2, 4, 5]), side_state(&other, &[6])]);
    assert!(is_whole(&out.state));
    assert_eq!(domain(&out.state), servers(&[1, 2]));
    // A session enabled after a hub was added takes what its owner declares (here, a link to hub 6 too).
    let mut later = reconfig(configured(), 1, 2, |c| set_role(c, 6, NetRole::Hub));
    add_user(&mut later, U, "alice", o(4), Some(ACCT));
    let later = applied(later, &[ev(o(4), 1, enable_up(U, &[1, 2, 3, 6]))]);
    assert_eq!(domain(&later), servers(&[1, 2, 3, 6]));
}

/// Merge: records of one generation keep the union of their domains (whichever wins the tie); a higher generation's
/// record wins whole, domain included.
#[test]
fn merge_unions_equal_generation_domains_and_takes_a_higher_generations() {
    let base = hydra_on(4, &[(5, true)]);
    let a = with_domain(applied(base.clone(), &[part(&[1, 4, 5])]), &[1]);
    let b = with_domain(applied(base.clone(), &[part(&[2, 4])]), &[2]);
    let out = merge_sides(&[side_state(&a, &[1, 4, 5]), side_state(&b, &[2, 4])]);
    assert_eq!(domain(&out.state), servers(&[1, 2]));
    let promoted = with_domain(applied(base.clone(), &[part(&[1, 2, 3, 5])]), &[1, 3]);
    assert_eq!(promoted.users[&U].generation, Generation(1));
    let old = with_domain(applied(base, &[part(&[4, 6])]), &[2]);
    let out = merge_sides(&[
        side_state(&promoted, &[1, 2, 3, 5]),
        side_state(&old, &[4, 6]),
    ]);
    assert_eq!(out.state.users[&U].generation, Generation(1));
    assert_eq!(domain(&out.state), servers(&[1, 3]));
}

// ---- A dead owner voted out by a signed config ----

/// A signed config removing the owner leaf promotes its Hydra session to the eligible standby with the highest
/// rendezvous weight among the config's members, as the leaf's restart would (generation + 1, the old primary not
/// kept, every standby unacked); the domain is derived from the new owner's declared uplinks (the old domain lay on
/// the side). Owner leaf 4 declares {1}; standbys 5 {2} and 6 {3}.
#[test]
fn config_removing_the_owner_leaf_promotes_its_session() {
    let base = hydra_up(4, &[1], &[(5, true, &[2])]);
    let s = reconfig(base, 1, 2, |c| drop_member(c, 4));
    assert_eq!(outcome(&s), Some((5, 1, vec![], vec![5])));
    assert_eq!(s.users[&U].owner, o(5));
    assert_eq!(hydra(&s, U).primary, at(5, 15));
    assert_eq!(domain(&s), servers(&[2]));
    assert_eq!(s.hydra_invariants(), Ok(()));
    // Two eligible standbys: the rendezvous pick.
    let two = hydra_up(4, &[1], &[(5, true, &[2]), (6, true, &[3])]);
    let s = reconfig(two.clone(), 1, 2, |c| drop_member(c, 4));
    let want = rendezvous_pick(U, Generation(0), &[5, 6]);
    assert_eq!(s.users[&U].owner.server, want);
    assert_eq!(s.users[&U].generation, Generation(1));
    let h = hydra(&s, U);
    assert_eq!(h.standbys.len(), 1);
    assert!(h.standbys.values().all(|sb| !sb.acked), "unacked again");
    // The same config also removing the rendezvous pick: the other standby, a member, is chosen.
    let other = if want == ServerId(5) { 6 } else { 5 };
    let s = reconfig(two, 1, 2, |c| {
        drop_member(c, 4);
        drop_member(c, want.0);
    });
    assert_eq!(outcome(&s), Some((other, 1, vec![], vec![5, 6])));
}

/// The owner-uplink domain rule holds for a removal too: on a split branch that cut off a hub of the domain, the
/// session is removed as a split user (no promotion); with the domain on the side (only an unrelated hub split
/// off), it is promoted.
#[test]
fn config_removing_the_owner_promotes_only_with_the_domain_on_the_side() {
    let base = hydra_up(4, &[1], &[(5, true, &[2])]);
    // h1 (the whole domain) split off.
    let cut = applied(base.clone(), &[part(&[2, 3, 4, 5, 6])]);
    let s = reconfig(cut, 2, 2, |c| drop_member(c, 4));
    assert!(!s.users.contains_key(&U), "removed as a split user");
    assert!(s.nicks.is_empty());
    // h3 split off: D = {1} still on the side; promoted, derived.
    let kept = applied(base, &[part(&[1, 2, 4, 5, 6])]);
    let s = reconfig(kept, 1, 2, |c| drop_member(c, 4));
    assert_eq!(outcome(&s), Some((5, 1, vec![], vec![5])));
    assert_eq!(domain(&s), servers(&[2]));
}

/// Without an eligible standby on a remaining member (none, only an unacked one, or only one on a server the same
/// config removes) the session goes with its owner, resumable or not (a removal never holds an orphan). A hub
/// owner's sessions end as at a hub's restart. Users of the remaining members are untouched.
#[test]
fn config_removing_the_owner_without_an_eligible_standby_removes_the_session() {
    let cases: Vec<(&str, State, Vec<u32>)> = vec![
        ("no standby", hydra_up(4, &[1], &[]), vec![4]),
        ("unacked", hydra_up(4, &[1], &[(5, false, &[2])]), vec![4]),
        (
            "the standby's server removed too",
            hydra_up(4, &[1], &[(5, true, &[2])]),
            vec![4, 5],
        ),
        ("hub owner", hydra_on(1, &[(5, true)]), vec![1]),
    ];
    for (name, s, drop) in cases {
        let mut s = s;
        add_user(&mut s, V, "bob", o(6), None);
        let mut resumable = s.clone();
        if let Some(u) = resumable.users.get_mut(&U) {
            u.resume = Some(ircu3_core::state::ResumeState {
                token_hash: TOKEN,
                tls: false,
                hold_ms: 60_000,
                held: None,
            });
        }
        for s in [s, resumable] {
            let s = reconfig(s, 2, 2, |c| {
                for d in &drop {
                    drop_member(c, *d);
                }
            });
            assert!(!s.users.contains_key(&U), "{name}");
            assert!(s.users.contains_key(&V), "{name}");
        }
    }
}

// ---- Properties ----

const SESSIONS: [SessionId; 3] = [SessionId(0x0a), SessionId(0x0b), SessionId(0x0c)];

/// Three users of `acct` (owners hub 1 and leaves 4 and 5), at `version`.
fn prop_base() -> State {
    let mut s = configured();
    for (i, (sid, owner)) in SESSIONS.iter().zip([1, 4, 5]).enumerate() {
        add_user(&mut s, *sid, &format!("n{i}"), o(owner), Some(ACCT));
    }
    s
}

fn arb_server() -> impl Strategy<Value = u32> {
    1u32..=6
}

fn arb_origin() -> impl Strategy<Value = OriginId> {
    (arb_server(), prop_oneof![4 => Just(1u64), 1 => Just(2u64)]).prop_map(|(s, i)| oi(s, i))
}

fn arb_attach() -> impl Strategy<Value = AttachId> {
    (arb_origin(), 0u64..3).prop_map(|(origin, n)| AttachId { origin, n })
}

fn arb_hydra_payload() -> impl Strategy<Value = Payload> {
    let sid = || proptest::sample::select(SESSIONS.to_vec());
    let token = || proptest::sample::select(vec![[1u8; 32], [2u8; 32]]);
    let ip = || prop_oneof![4 => Just(IP.to_string()), 1 => Just("198.51.100.1".to_string())];
    let uplinks = || {
        proptest::sample::select(vec![
            servers(&[1, 2, 3]),
            servers(&[1]),
            servers(&[2, 3]),
            servers(&[]),
        ])
    };
    prop_oneof![
        3 => (sid(), token(), ip(), uplinks()).prop_map(|(session, token_hash, ip, uplinks)| {
            Payload::HydraEnable {
                session,
                token_hash,
                ip,
                uplinks,
            }
        }),
        3 => (sid(), arb_attach(), ip(), uplinks()).prop_map(|(session, attach, ip, uplinks)| {
            Payload::HydraAttach {
                session,
                attach,
                account: ACCT.into(),
                ip,
                uplinks,
            }
        }),
        3 => (sid(), arb_attach()).prop_map(|(session, a)| ack(session, a)),
        1 => (sid(), arb_attach()).prop_map(|(session, a)| detach(session, a)),
        2 => (sid(), arb_attach(), any::<bool>())
            .prop_map(|(session, to, keep)| promote(session, to, keep)),
        1 => (sid(), token()).prop_map(|(session, token_hash)| Payload::HydraRekey {
            session,
            token_hash
        }),
    ]
}

fn arb_payload() -> impl Strategy<Value = Payload> {
    let sid = || proptest::sample::select(SESSIONS.to_vec());
    prop_oneof![
        24 => arb_hydra_payload(),
        2 => (sid(), proptest::sample::select(vec!["x", "y", "N0"]))
            .prop_map(|(session, nick)| Payload::NickChange {
                session,
                nick: nick.into()
            }),
        1 => sid().prop_map(|session| Payload::UserQuit {
            session,
            reason: "bye".into()
        }),
        2 => (arb_server(), 0u64..3).prop_map(|(s, old)| Payload::ServerRestarted {
            server: ServerId(s),
            old_incarnation: Incarnation(old),
        }),
    ]
}

/// One step of a random history: an origin, a payload, an envelope generation (`None`: the session's current one)
/// and whether to steer the event towards one that applies (`natural`, with `pick` choosing an existing standby).
#[derive(Debug, Clone)]
struct Step {
    origin: OriginId,
    payload: Payload,
    generation: Option<u32>,
    natural: bool,
    pick: u8,
}

fn arb_history() -> impl Strategy<Value = Vec<Step>> {
    proptest::collection::vec(
        (
            arb_origin(),
            arb_payload(),
            prop_oneof![3 => Just(None), 1 => (0u32..3).prop_map(Some)],
            prop_oneof![3 => Just(true), 1 => Just(false)],
            any::<u8>(),
        )
            .prop_map(|(origin, payload, generation, natural, pick)| Step {
                origin,
                payload,
                generation,
                natural,
                pick,
            }),
        0..96,
    )
}

/// The event `step` becomes against `s`: a natural step comes from the server that may emit it and names an
/// existing standby where the payload needs one.
fn steer(s: &State, step: &Step) -> (OriginId, Payload) {
    let mut origin = step.origin;
    let mut payload = step.payload.clone();
    let Some(user) = session_of(&payload).and_then(|sid| s.users.get(&sid)) else {
        return (origin, payload);
    };
    if !step.natural {
        return (origin, payload);
    }
    let standbys: Vec<AttachId> = user
        .hydra
        .as_ref()
        .map(|h| h.standbys.keys().copied().collect())
        .unwrap_or_default();
    let existing = |fallback: AttachId| {
        if standbys.is_empty() {
            fallback
        } else {
            standbys[usize::from(step.pick) % standbys.len()]
        }
    };
    match &mut payload {
        Payload::HydraAttach { attach, .. } => origin = attach.origin,
        Payload::HydraAck { attach, server, .. } => {
            *attach = existing(*attach);
            *server = attach.origin.server;
            origin = user.owner;
        }
        Payload::HydraPromote { to, .. } => {
            *to = existing(*to);
            origin = user.owner;
        }
        Payload::HydraDetach { attach, .. } => {
            *attach = existing(*attach);
            origin = if step.pick.is_multiple_of(2) {
                attach.origin
            } else {
                user.owner
            };
        }
        Payload::HydraEnable { .. }
        | Payload::HydraRekey { .. }
        | Payload::NickChange { .. }
        | Payload::UserQuit { .. } => origin = user.owner,
        _ => {}
    }
    (origin, payload)
}

/// Turns the history into events against `s` as it evolves, applying each; calls `check(before, event, after)`.
fn run(
    mut s: State,
    history: &[Step],
    mut check: impl FnMut(&State, &Event, &State) -> Result<(), TestCaseError>,
) -> Result<State, TestCaseError> {
    for (i, step) in history.iter().enumerate() {
        let (origin, payload) = steer(&s, step);
        let current = session_of(&payload)
            .and_then(|sid| s.users.get(&sid))
            .map_or(0, |u| u.generation.0);
        let e = evg(
            origin,
            i as u64 + 1,
            step.generation.unwrap_or(current),
            payload,
        );
        let before = s.clone();
        apply(&mut s, &e);
        check(&before, &e, &s)?;
    }
    Ok(s)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn invariants_hold_after_every_event(history in arb_history()) {
        run(prop_base(), &history, |_, e, after| {
            prop_assert_eq!(after.hydra_invariants(), Ok(()), "after {:?}", e);
            for u in after.users.values() {
                if let Some(h) = &u.hydra {
                    // At most one attachment per server; the owner is never a standby.
                    let mut seen = BTreeSet::from([u.owner.server]);
                    for a in h.standbys.keys() {
                        prop_assert!(seen.insert(a.origin.server));
                        prop_assert_ne!(a.origin, u.owner);
                    }
                    prop_assert!(!h.standbys.contains_key(&h.primary));
                    prop_assert!(h.standbys.len() <= rules::MAX_HYDRA_STANDBYS);
                }
            }
            Ok(())
        })?;
    }

    #[test]
    fn generation_and_acked_servers_are_monotone(history in arb_history()) {
        run(prop_base(), &history, |before, e, after| {
            for (sid, u) in &after.users {
                if let Some(old) = before.users.get(sid) {
                    prop_assert!(u.generation >= old.generation, "after {:?}", e);
                    if let (Some(h0), Some(h1)) = (&old.hydra, &u.hydra) {
                        prop_assert!(h1.acked_servers.is_superset(&h0.acked_servers));
                    }
                }
            }
            Ok(())
        })?;
    }

    #[test]
    fn applying_a_duplicate_changes_nothing(history in arb_history()) {
        run(prop_base(), &history, |_, e, after| {
            let mut again = after.clone();
            apply(&mut again, e);
            prop_assert_eq!(&again, after, "duplicate of {:?}", e);
            Ok(())
        })?;
    }


}

/// The random histories above reach every rule: sessions get enabled, standbys acked, and sessions promoted (by
/// `HydraPromote` and by `ServerRestarted`), so the properties are not vacuous.
#[test]
fn random_histories_exercise_every_rule() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let (mut enabled, mut acked, mut promoted, mut restart_promoted) = (0, 0, 0, 0);
    for _ in 0..200 {
        let history = arb_history()
            .new_tree(&mut runner)
            .expect("history")
            .current();
        run(prop_base(), &history, |before, e, after| {
            for (sid, u) in &after.users {
                let Some(old) = before.users.get(sid) else {
                    continue;
                };
                if old.hydra.is_none() && u.hydra.is_some() {
                    enabled += 1;
                }
                let (Some(h0), Some(h1)) = (&old.hydra, &u.hydra) else {
                    continue;
                };
                let count = |h: &HydraSession| h.standbys.values().filter(|s| s.acked).count();
                if count(h1) > count(h0) {
                    acked += 1;
                }
                if u.generation > old.generation {
                    match e.payload {
                        Payload::HydraPromote { .. } => promoted += 1,
                        Payload::ServerRestarted { server, .. } => {
                            // Only a leaf's restart promotes (final rule).
                            assert!(server.0 >= 4, "a hub's restart promoted: {e:?}");
                            restart_promoted += 1;
                        }
                        _ => {}
                    }
                }
            }
            Ok(())
        })
        .expect("run");
    }
    assert!(
        enabled > 100 && acked > 40 && promoted > 10 && restart_promoted > 2,
        "enabled {enabled}, acked {acked}, promoted {promoted}, restart {restart_promoted}"
    );
}

/// Operator classes (supersedes the Hydra operator rule's `+O` rule): a migrating operator keeps `+o` and its grant; the grant's scope still
/// bounds what it may do, so after the move to server 2 a KILL of a user on server 2 by an operator scoped to server
/// 1 does nothing, while one of a user on server 1 does.
#[test]
fn promotion_keeps_the_oper_grant_and_scope_still_bounds_kill() {
    let mut s = session(&[at(2, 7)]);
    let grant = scoped_grant();
    s.users.get_mut(&U).expect("U").oper = Some(grant.clone());
    let s = applied(s, &[ev(o(1), 30, promote(U, at(2, 7), false))]);
    assert_eq!(s.users[&U].owner, o(2), "promoted");
    assert_eq!(s.users[&U].oper, Some(grant), "kept");
    let auth = rules::oper_authority(&s, &s.users[&U]).expect("an operator");
    assert!(auth.may(
        ircu3_core::privs::Priv::Kill,
        ircu3_core::oper::Target::Server(ServerId(1))
    ));
    assert!(!auth.may(
        ircu3_core::privs::Priv::Kill,
        ircu3_core::oper::Target::Server(ServerId(2))
    ));
}
