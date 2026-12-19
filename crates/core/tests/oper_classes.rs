//! Network-wide operator classes: the authority/scope table per command, classes resolved live from the
//! signed network config, the de-oper sweep of `OPER` grants whose class disappears (on a config and after a merge)
//! while service grants stay, and the config checks.
//!
//! Expected values are written out by hand.

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, ModeChange, Payload, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::merge::{SideState, merge_sides};
use ircu3_core::netconfig::{self, NetConfig, NetMember, NetRole};
use ircu3_core::oper::{self, OperClass, OperGrant, OperScope, Target};
use ircu3_core::privs::{Priv, Privs};
use ircu3_core::rules;
use ircu3_core::state::{State, UserModes};

const SECRET: [u8; 32] = [7; 32];
const ALICE: SessionId = SessionId(0xa1);
const BOB: SessionId = SessionId(0xb0);
const CAROL: SessionId = SessionId(0xca);
const HOUR: u64 = 3_600_000;

fn o(server: u32) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

fn stamp(server: u32, wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

fn ev(server: u32, wall_ms: u64, session: Option<SessionId>, payload: Payload) -> Event {
    Event {
        origin: o(server),
        seq: wall_ms,
        stamp: stamp(server, wall_ms),
        session: session.map(|s| (s, Generation(0))),
        payload,
    }
}

fn member(id: u32) -> NetMember {
    NetMember {
        id: ServerId(id),
        name: format!("s{id}"),
        role: NetRole::Hub,
        votes: 1,
        address: Some(format!("s{id}:7000")),
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        client_address: None,
    }
}

/// Hubs s1-s3, the default classes.
fn config(version: u64) -> NetConfig {
    NetConfig {
        version,
        name: "net".into(),
        admin_key: netconfig::public_key(&SECRET),
        members: (1..=3).map(member).collect(),
        links: Vec::new(),
        features: Default::default(),
        limits: Default::default(),
        quorum: Default::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: oper::default_oper_classes(),
        p10: None,
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    }
}

fn signed(wall_ms: u64, config: &NetConfig) -> Event {
    ev(
        1,
        wall_ms,
        None,
        Payload::NetworkConfig {
            signature: config.sign(&SECRET),
            config: config.clone(),
            votes: 0,
        },
    )
}

fn introduce(server: u32, wall: u64, sid: SessionId, nick: &str) -> Event {
    ev(
        server,
        wall,
        Some(sid),
        Payload::UserIntroduce {
            account_id: 0,
            account_flags: 0,
            session: sid,
            nick: nick.into(),
            ident: nick.into(),
            host: format!("{nick}.example"),
            ip: "192.0.2.1".into(),
            realname: String::new(),
            account: None,
            umodes: UserModes::default(),
            tls: false,
            invisible: false,
        },
    )
}

fn grant(server: u32, wall: u64, sid: SessionId, grant: OperGrant) -> Event {
    ev(
        server,
        wall,
        Some(sid),
        Payload::UserMode {
            session: sid,
            changes: vec![UserModeChange::Oper { grant }],
        },
    )
}

fn by_oper(class: &str, node: u32, scope: Option<&[u32]>) -> OperGrant {
    OperGrant::Oper {
        class: class.into(),
        scope: scope.map(servers),
        entry: "admin".into(),
        node: ServerId(node),
    }
}

fn by_service(class: &str, scope: Option<&[u32]>) -> OperGrant {
    OperGrant::Service {
        class: class.into(),
        scope: scope.map(servers),
    }
}

fn servers(ids: &[u32]) -> OperScope {
    OperScope::Servers(ids.iter().map(|i| ServerId(*i)).collect())
}

fn run(mut s: State, events: &[Event]) -> State {
    for e in events {
        apply(&mut s, e);
    }
    s
}

/// Under `config(1)`: alice on s1, bob on s1, carol on s2; `#g` created (so opped) by bob.
fn base() -> State {
    let s = State::genesis(Some(netconfig::public_key(&SECRET)));
    let join = |server, wall, sid, chan: &str| {
        ev(
            server,
            wall,
            Some(sid),
            Payload::ChannelJoin {
                session: sid,
                channel: chan.into(),
                key: None,
            },
        )
    };
    run(
        s,
        &[
            signed(5, &config(1)),
            introduce(1, 10, ALICE, "alice"),
            introduce(1, 11, BOB, "bob"),
            introduce(2, 12, CAROL, "carol"),
            join(1, 13, BOB, "#g"),
        ],
    )
}

fn kill(wall: u64, target: SessionId) -> Event {
    ev(
        1,
        wall,
        Some(ALICE),
        Payload::UserKill {
            session: ALICE,
            target,
            reason: "x".into(),
        },
    )
}

fn opmode(wall: u64, channel: &str, target: SessionId) -> Event {
    ev(
        1,
        wall,
        Some(ALICE),
        Payload::OperMode {
            session: ALICE,
            channel: channel.into(),
            changes: vec![ModeChange::Op { target, on: false }],
        },
    )
}

fn gline(wall: u64) -> Event {
    ev(
        1,
        wall,
        Some(ALICE),
        Payload::GlineSet {
            session: ALICE,
            mask: "*@nowhere.example".into(),
            reason: "r".into(),
            expire_ms: wall + HOUR,
            lifetime_ms: 0,
            active: Some(true),
        },
    )
}

fn jupe(wall: u64) -> Event {
    ev(
        1,
        wall,
        Some(ALICE),
        Payload::JupeSet {
            session: ALICE,
            server: "old.example".into(),
            reason: "r".into(),
            expire_ms: wall + HOUR,
            active: true,
        },
    )
}

/// Alice (on s1) with grant `g` tries each command: KILL bob (s1) and carol (s2), OPMODE `#g` (channels are
/// network-wide operations), GLINE and JUPE (network). Scope covers where the command takes effect (the victim's server for KILL), not where alice is
/// connected.
#[test]
fn authority_and_scope_table_per_command() {
    type Row = (&'static str, Option<OperGrant>, [bool; 5]);
    let rows: Vec<Row> = vec![
        ("not an operator", None, [false; 5]),
        (
            "oper, network",
            Some(by_service("oper", None)),
            [true, true, true, true, true],
        ),
        (
            "oper, OPER on s1 scoped to s1",
            Some(by_oper("oper", 1, Some(&[1]))),
            [true, false, false, false, false],
        ),
        (
            "oper, scoped to s2 only (not where alice is)",
            Some(by_service("oper", Some(&[2]))),
            [false, true, false, false, false],
        ),
        (
            "helper, network: no KILL/OPMODE/GLINE/JUPE",
            Some(by_service("helper", None)),
            [false; 5],
        ),
    ];
    for (name, g, want) in rows {
        let mut s = base();
        if let Some(g) = g {
            s = run(s, &[grant(1, 20, ALICE, g)]);
            assert!(s.users[&ALICE].oper.is_some(), "{name}: granted");
        }
        let got = [
            !run(s.clone(), &[kill(30, BOB)]).users.contains_key(&BOB),
            !run(s.clone(), &[kill(30, CAROL)])
                .users
                .contains_key(&CAROL),
            !run(s.clone(), &[opmode(30, "#g", BOB)]).channels["#g"].members[&BOB].op,
            !run(s.clone(), &[gline(30)]).glines.is_empty(),
            !run(s.clone(), &[jupe(30)]).jupes.is_empty(),
        ];
        assert_eq!(got, want, "{name}");
    }
}

/// A class edit by a signed config takes effect at once, without re-opering: privileges and scope follow the live
/// class.
#[test]
fn a_class_edit_takes_effect_without_reoper() {
    let s = run(base(), &[grant(1, 20, ALICE, by_oper("oper", 1, None))]);
    let may_kill = |s: &State, at: u32| {
        rules::oper_authority(s, &s.users[&ALICE])
            .is_some_and(|a| a.may(Priv::Kill, Target::Server(ServerId(at))))
    };
    assert!(may_kill(&s, 1) && may_kill(&s, 2));
    // The oper class loses KILL.
    let mut c2 = config(2);
    c2.oper_classes[2].privs.clear(Priv::Kill);
    let s2 = run(s.clone(), &[signed(40, &c2)]);
    assert!(!may_kill(&s2, 1), "KILL gone");
    assert!(run(s2, &[kill(50, BOB)]).users.contains_key(&BOB));
    // The oper class is narrowed to s2.
    let mut c3 = config(2);
    c3.oper_classes[2].scope = servers(&[2]);
    let s3 = run(s.clone(), &[signed(40, &c3)]);
    assert!(!may_kill(&s3, 1) && may_kill(&s3, 2));
    assert!(run(s3.clone(), &[kill(50, BOB)]).users.contains_key(&BOB));
    assert!(!run(s3, &[kill(50, CAROL)]).users.contains_key(&CAROL));
}

/// A class deleted from the config de-opers its `OPER` grants on every node alike (no event), but a service grant
/// stays in the record: it gives no operator authority until services remove it (and regains the class's privileges
/// if the class comes back).
#[test]
fn class_deletion_deopers_oper_grants_but_not_service_grants() {
    let s = run(
        base(),
        &[
            grant(1, 20, ALICE, by_oper("oper", 1, None)),
            grant(1, 21, BOB, by_service("oper", None)),
            grant(2, 22, CAROL, by_oper("admin", 2, None)),
        ],
    );
    let mut c2 = config(2);
    c2.oper_classes.retain(|c| c.name != "oper");
    let s2 = run(s, &[signed(40, &c2)]);
    assert_eq!(s2.users[&ALICE].oper, None, "OPER grant swept");
    assert_eq!(
        s2.users[&BOB].oper,
        Some(by_service("oper", None)),
        "service grant kept"
    );
    // A grant of a class that is gone is no operator authority at all (the
    // replicated record keeps the service grant; it counts again once the class is back).
    assert_eq!(rules::oper_authority(&s2, &s2.users[&BOB]), None);
    assert!(s2.users[&CAROL].oper.is_some(), "other classes untouched");
    // The class comes back: the service grant has its privileges again.
    let s3 = run(s2, &[signed(50, &config(3))]);
    let bob = rules::oper_authority(&s3, &s3.users[&BOB]).expect("+o");
    assert!(bob.has(Priv::Kill));
    assert_eq!(
        s3.users[&ALICE].oper, None,
        "a swept grant does not come back"
    );
}

/// A rejected config (bad signature) sweeps nothing.
#[test]
fn only_an_accepted_config_sweeps() {
    let s = run(base(), &[grant(1, 20, ALICE, by_oper("oper", 1, None))]);
    let mut c2 = config(2);
    c2.oper_classes.retain(|c| c.name != "oper");
    let mut bad = signed(40, &c2);
    if let Payload::NetworkConfig { signature, .. } = &mut bad.payload {
        signature[0] ^= 1;
    }
    let s2 = run(s, &[bad]);
    assert!(s2.users[&ALICE].oper.is_some());
    assert_eq!(s2.network.as_ref().map(|n| n.version), Some(1));
}

/// After a merge the merged config decides: one side deleted a class while the other granted it by `OPER`; the
/// merged state has no `OPER` grant of it (a service grant stays).
#[test]
fn a_merge_sweeps_the_oper_grants_of_a_deleted_class() {
    let s = run(base(), &[grant(1, 19, BOB, by_service("oper", None))]);
    let mut a = run(s.clone(), &[grant(1, 20, ALICE, by_oper("oper", 1, None))]);
    let mut b = s;
    let mut c2 = config(2);
    c2.oper_classes.retain(|c| c.name != "oper");
    b = run(b, &[signed(30, &c2)]);
    a.side = Some([ServerId(1), ServerId(2)].into());
    b.side = Some([ServerId(3)].into());
    let out = merge_sides(&[SideState { state: a }, SideState { state: b }]).state;
    assert_eq!(out.network.as_ref().map(|n| n.version), Some(2));
    assert_eq!(out.users[&ALICE].oper, None, "swept after the merge");
    assert_eq!(out.users[&BOB].oper, Some(by_service("oper", None)));
}

#[test]
fn config_check_bounds_the_classes() {
    let ok = config(1);
    assert_eq!(ok.check(), Ok(()));
    let bad = |f: fn(&mut NetConfig)| {
        let mut c = config(1);
        f(&mut c);
        c.check()
    };
    assert_eq!(
        bad(|c| c.oper_classes.swap(0, 1)),
        Err("oper classes not sorted by unique name")
    );
    assert_eq!(
        bad(|c| c.oper_classes[1].name = "admin".into()),
        Err("oper classes not sorted by unique name")
    );
    assert_eq!(
        bad(|c| c.oper_classes[0].name = "Admin".into()),
        Err("oper class name is not [a-z0-9_-]{1,32}")
    );
    assert_eq!(
        bad(|c| c.oper_classes[0].privs.set(Priv::LocalKill)),
        Err("oper class holds an unknown or retired privilege")
    );
    assert_eq!(
        bad(|c| c.oper_classes[0].privs = Privs(1 << 40)),
        Err("oper class holds an unknown or retired privilege")
    );
    assert_eq!(
        bad(|c| c.oper_classes[0].scope = OperScope::Servers(Vec::new())),
        Err("oper class scope is empty or not sorted")
    );
    assert_eq!(
        bad(|c| c.oper_classes[0].scope = servers(&[9])),
        Err("oper class scope names a non-member")
    );
    assert_eq!(
        bad(|c| {
            c.oper_classes = (0..33)
                .map(|i| OperClass {
                    name: format!("c{i:02}"),
                    privs: Privs::NONE,
                    scope: OperScope::Network,
                })
                .collect();
        }),
        Err("too many oper classes")
    );
    assert_eq!(bad(|c| c.oper_classes.clear()), Ok(()), "no classes at all");
}

/// JSON of a config from before operator classes (no `oper_classes`) reads with the default classes; with no config applied at
/// all the default classes resolve too.
#[test]
fn defaults_when_absent() {
    let mut v = serde_json::to_value(config(1)).expect("json");
    v.as_object_mut().expect("object").remove("oper_classes");
    let back: NetConfig = serde_json::from_value(v).expect("reads");
    assert_eq!(back.oper_classes, oper::default_oper_classes());
    let s = State::new();
    assert_eq!(rules::oper_classes(&s).len(), 3);
    assert!(rules::oper_class_exists(&s, "oper"));
}
