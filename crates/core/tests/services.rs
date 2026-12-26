//! Service members (docs/design/service-members.md): the signed grant and its encoding, the authority check
//! in apply (allowed, refused, refused alike on two nodes, a config change mid-log moving the authority at its
//! position), pseudo-user ownership, and pseudo-users quitting when the service restarts or splits away.
//!
//! Expected values are written out by hand.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::apply;
use ircu3_core::encoding;
use ircu3_core::event::{ChanFlag, Event, ModeChange, Payload, ServiceAct, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::log::Log;
use ircu3_core::netconfig::{self, NetConfig, NetLink, NetMember, NetRole};
use ircu3_core::oper;
use ircu3_core::service::{self, Refusal, Scope, ServiceGrant};
use ircu3_core::state::{ChannelModes, State, UserModes};

const SECRET: [u8; 32] = [7; 32];
const SVC: u32 = 9;
const SVC2: u32 = 10;
const ALICE: SessionId = SessionId(0xa1);
const XUSER: SessionId = SessionId(0x51);
const YUSER: SessionId = SessionId(0x52);
const OTHER: SessionId = SessionId(0x61);
const HOUR: u64 = 3_600_000;

fn o(server: u32) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

fn ev(server: u32, wall_ms: u64, session: Option<SessionId>, payload: Payload) -> Event {
    Event {
        origin: o(server),
        seq: wall_ms,
        stamp: Stamp {
            wall_ms,
            counter: 0,
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        session: session.map(|s| (s, Generation(0))),
        payload,
    }
}

fn member(id: u32, role: NetRole) -> NetMember {
    let service = role == NetRole::Service;
    NetMember {
        id: ServerId(id),
        name: format!("s{id}"),
        role,
        votes: u16::from(role == NetRole::Hub),
        address: (!service).then(|| format!("s{id}:7000")),
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        client_address: None,
    }
}

fn x_grant() -> ServiceGrant {
    ServiceGrant {
        nicks: vec!["X".into(), "X?".into()],
        max_pseudo_users: 2,
        umodes: "ik".into(),
        gline_max_ms: HOUR,
        ..ServiceGrant::new(
            "s9",
            &[
                Scope::Pseudo,
                Scope::AccountSet,
                Scope::UserKill,
                Scope::Gline,
                Scope::ChannelKick,
                Scope::ChannelMode,
                Scope::ChannelTopic,
            ],
        )
    }
}

/// Hubs s1-s2, service s9 (X) linked to s1, service s10 (Y) linked to s2.
fn config(version: u64) -> NetConfig {
    NetConfig {
        version,
        name: "net".into(),
        admin_key: netconfig::public_key(&SECRET),
        members: vec![
            member(1, NetRole::Hub),
            member(2, NetRole::Hub),
            member(SVC, NetRole::Service),
            member(SVC2, NetRole::Service),
        ],
        links: vec![
            NetLink {
                a: "s9".into(),
                b: "s1".into(),
            },
            NetLink {
                a: "s10".into(),
                b: "s2".into(),
            },
        ],
        features: Default::default(),
        limits: Default::default(),
        quorum: Default::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: oper::default_oper_classes(),
        p10: None,
        registration_checks: Vec::new(),
        sline: None,
        services: vec![
            ServiceGrant {
                nicks: vec!["Y".into()],
                ..ServiceGrant::new("s10", &[Scope::Pseudo])
            },
            x_grant(),
        ],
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

fn introduce(server: u32, wall: u64, sid: SessionId, nick: &str, umodes: UserModes) -> Event {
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
            umodes,
            tls: false,
            invisible: false,
        },
    )
}

/// The config applied, alice on s1 in #chan (op), X (s9, `+k`) and Y (s10) introduced.
fn base() -> State {
    let mut s = State::genesis(Some(netconfig::public_key(&SECRET)));
    apply(&mut s, &signed(1, &config(1)));
    assert!(s.network.is_some(), "the config applies");
    apply(
        &mut s,
        &introduce(1, 2, ALICE, "alice", UserModes::default()),
    );
    apply(
        &mut s,
        &ev(
            1,
            3,
            Some(ALICE),
            Payload::ChannelJoin {
                session: ALICE,
                channel: "#chan".into(),
                key: None,
            },
        ),
    );
    let k = UserModes {
        chserv: true,
        ..UserModes::default()
    };
    apply(&mut s, &introduce(SVC, 4, XUSER, "X", k));
    apply(
        &mut s,
        &introduce(SVC2, 5, YUSER, "Y", UserModes::default()),
    );
    assert!(s.users.contains_key(&XUSER) && s.users.contains_key(&YUSER));
    s
}

fn refused(s: &State, e: &Event) -> Option<Refusal> {
    service::refusal(s, e)
}

#[test]
fn config_checks_service_members() {
    assert_eq!(config(1).check(), Ok(()));
    let bad = |f: &dyn Fn(&mut NetConfig)| {
        let mut c = config(1);
        f(&mut c);
        c.check()
    };
    assert_eq!(
        bad(&|c| c.members[2].votes = 1),
        Err("service member with votes")
    );
    assert_eq!(
        bad(&|c| c.members[2].address = Some("s9:7000".into())),
        Err("service member with an address")
    );
    assert_eq!(
        bad(&|c| {
            c.services.pop();
        }),
        Err("service member without a grant")
    );
    assert_eq!(
        bad(&|c| c.services[1].member = "s1".into()),
        Err("service grants not sorted by unique member")
    );
    assert_eq!(
        bad(&|c| c.services.reverse()),
        Err("service grants not sorted by unique member")
    );
    assert_eq!(
        bad(&|c| {
            c.members.push(member(20, NetRole::Leaf));
            c.links.push(NetLink {
                a: "s9".into(),
                b: "s20".into(),
            });
        }),
        Err("service member linked to a member that is not a hub")
    );
    assert_eq!(
        bad(&|c| c.services[1].max_pseudo_users = 0),
        Err("service max_pseudo_users out of range")
    );
    assert_eq!(
        bad(&|c| c.services[1].umodes = "z".into()),
        Err("service umodes holds a letter that is not grantable")
    );
    // Never the P10 border: that is a gateway member.
    let mut c = config(1);
    c.p10 = Some(Box::new(ircu3_core::p10::P10Config {
        name: "mesh.example.net".into(),
        numeric: ircu3_core::p10::ServerNumeric(9),
        description: "the mesh".into(),
        gateway: "s9".into(),
        oper_class: "oper".into(),
        uworld: Vec::new(),
        servers: Vec::new(),
        uplinks: vec!["hub.example.net".into()],
        network_features: false,
        network_time: false,
    }));
    assert_eq!(c.check(), Err("p10 gateway is not a gateway member"));
    // Quorum: a service member's (zero) votes never count.
    assert_eq!(config(1).total_votes(), 2);
    assert!(config(1).is_service(ServerId(SVC)));
    assert!(!config(1).is_service(ServerId(1)));
    assert_eq!(
        config(1).non_service_ids(),
        BTreeSet::from([ServerId(1), ServerId(2)])
    );
    assert_eq!(
        config(1).service_named("S9").map(|m| m.id),
        Some(ServerId(SVC))
    );
}

/// The grants round-trip through every format; JSON names the scopes.
#[test]
fn grants_round_trip_every_format() {
    let with = config(1);
    let mut plain = with.clone();
    plain.services.clear();
    plain.members.truncate(2);
    plain.links.clear();
    let bytes = with.signing_bytes();
    assert_eq!(encoding::decode::<NetConfig>(&bytes), Ok(with.clone()));
    let json = serde_json::to_value(&with).expect("json");
    assert_eq!(json["services"][1]["scopes"][0], "pseudo");
    assert_eq!(json["services"][1]["scopes"][1], "channel.mode");
    assert_eq!(json["members"][2]["role"], "service");
    assert_eq!(
        serde_json::from_value::<NetConfig>(json).ok().as_ref(),
        Some(&with)
    );
    let mp = rmp_serde::to_vec_named(&with).expect("msgpack");
    assert_eq!(
        rmp_serde::from_slice::<NetConfig>(&mp).ok().as_ref(),
        Some(&with)
    );
    // Without grants the JSON has no key.
    assert!(
        serde_json::to_value(&plain)
            .expect("json")
            .get("services")
            .is_none()
    );
    // An unknown scope name is refused.
    let mut json = serde_json::to_value(&with).expect("json");
    json["services"][1]["scopes"][0] = "nope".into();
    assert!(serde_json::from_value::<NetConfig>(json).is_err());
    assert_eq!(encoding::encode(&NetRole::Service), [2]);
}

#[test]
fn pseudo_users_within_the_grant() {
    let s = base();
    assert_eq!(s.users[&XUSER].owner.server, ServerId(SVC));
    // A nick outside `nicks`.
    let e = introduce(SVC, 10, OTHER, "Z", UserModes::default());
    assert_eq!(refused(&s, &e), Some(Refusal::Nick));
    // `X2` matches `X?`: the second and last pseudo-user.
    let e2 = introduce(SVC, 10, OTHER, "X2", UserModes::default());
    assert_eq!(refused(&s, &e2), None);
    let mut s2 = s.clone();
    apply(&mut s2, &e2);
    assert!(s2.users.contains_key(&OTHER));
    let e3 = introduce(SVC, 11, SessionId(0x77), "X3", UserModes::default());
    assert_eq!(refused(&s2, &e3), Some(Refusal::TooMany));
    // `+w` is not granted.
    let w = UserModes {
        wallops: true,
        ..UserModes::default()
    };
    assert_eq!(
        refused(&s, &introduce(SVC, 10, OTHER, "X2", w)),
        Some(Refusal::Umode)
    );
    // Y's service may not take X's names; client connections are never a service's.
    assert_eq!(
        refused(&s, &introduce(SVC2, 10, OTHER, "X2", UserModes::default())),
        Some(Refusal::Nick)
    );
    let connect = ev(
        SVC,
        10,
        Some(OTHER),
        Payload::UserConnect {
            session: OTHER,
            nick: "X2".into(),
            ident: "x".into(),
            host: "h".into(),
        },
    );
    assert_eq!(refused(&s, &connect), Some(Refusal::NotForServices));
    let mut s3 = s.clone();
    apply(&mut s3, &connect);
    assert_eq!(s3, s, "refused: nothing changes");
    // A pseudo-user may not take an operator grant.
    let op = ev(
        SVC,
        10,
        Some(XUSER),
        Payload::UserMode {
            session: XUSER,
            changes: vec![UserModeChange::Oper {
                grant: oper::OperGrant::Service {
                    class: "oper".into(),
                    scope: None,
                },
            }],
        },
    );
    assert_eq!(refused(&s, &op), Some(Refusal::Umode));
}

#[test]
fn scoped_acts_apply_and_unscoped_are_refused() {
    let s = base();
    // account.set on alice (not the service's own user): the owner's-server rule does not stop it.
    let mut a = s.clone();
    apply(
        &mut a,
        &ev(
            SVC,
            10,
            Some(ALICE),
            Payload::UserAccount {
                session: ALICE,
                account: "alice".into(),
                id: 42,
                flags: None,
            },
        ),
    );
    assert_eq!(a.users[&ALICE].account.as_deref(), Some("alice"));
    assert_eq!(a.users[&ALICE].account_meta.id, 42);
    // Y's service has no account.set.
    let by_y = ev(
        SVC2,
        10,
        Some(ALICE),
        Payload::UserAccount {
            session: ALICE,
            account: "mallory".into(),
            id: 0,
            flags: None,
        },
    );
    assert_eq!(refused(&s, &by_y), Some(Refusal::Scope(Scope::AccountSet)));
    let mut b = s.clone();
    apply(&mut b, &by_y);
    assert_eq!(b.users[&ALICE].account, None);
    // A kick without op (channel.kick), a topic without being in the channel (channel.topic), a forced mode.
    let mut c = s.clone();
    apply(
        &mut c,
        &ev(
            SVC,
            11,
            Some(XUSER),
            Payload::ChannelTopic {
                session: XUSER,
                channel: "#chan".into(),
                text: "by X".into(),
            },
        ),
    );
    assert_eq!(
        c.channels["#chan"].topic.as_ref().map(|t| t.text.as_str()),
        Some("by X")
    );
    apply(
        &mut c,
        &ev(
            SVC,
            12,
            Some(XUSER),
            Payload::ChannelMode {
                session: XUSER,
                channel: "#chan".into(),
                changes: vec![
                    ModeChange::Flag {
                        flag: ChanFlag::Moderated,
                        on: true,
                    },
                    ModeChange::Op {
                        target: ALICE,
                        on: false,
                    },
                ],
            },
        ),
    );
    assert!(c.channels["#chan"].modes.moderated);
    assert!(!c.channels["#chan"].members[&ALICE].op);
    // `+R` needs channel.register.
    let reg = ev(
        SVC,
        13,
        Some(XUSER),
        Payload::ChannelMode {
            session: XUSER,
            channel: "#chan".into(),
            changes: vec![ModeChange::Flag {
                flag: ChanFlag::Registered,
                on: true,
            }],
        },
    );
    assert_eq!(
        refused(&c, &reg),
        Some(Refusal::Scope(Scope::ChannelRegister))
    );
    apply(
        &mut c,
        &ev(
            SVC,
            14,
            Some(XUSER),
            Payload::ChannelKick {
                session: XUSER,
                channel: "#chan".into(),
                target: ALICE,
                reason: "bye".into(),
            },
        ),
    );
    assert!(
        !c.channels.contains_key("#chan"),
        "alice was the last member"
    );
    // Y's pseudo-user has no channel.kick: an ordinary kick, which needs op (and Y is no member).
    let mut d = s.clone();
    apply(
        &mut d,
        &ev(
            SVC2,
            14,
            Some(YUSER),
            Payload::ChannelKick {
                session: YUSER,
                channel: "#chan".into(),
                target: ALICE,
                reason: "bye".into(),
            },
        ),
    );
    assert!(d.channels["#chan"].members.contains_key(&ALICE));
    // A pseudo-user of another service is not a service's to use.
    let foreign = ev(
        SVC,
        15,
        Some(YUSER),
        Payload::UserQuit {
            session: YUSER,
            reason: "x".into(),
        },
    );
    assert_eq!(refused(&s, &foreign), Some(Refusal::NotOwn));
}

#[test]
fn kills_and_glines_within_the_grant() {
    let s = base();
    let kill = |target| {
        ev(
            SVC,
            20,
            Some(XUSER),
            Payload::UserKill {
                session: XUSER,
                target,
                reason: "drone".into(),
            },
        )
    };
    let mut k = s.clone();
    apply(&mut k, &kill(ALICE));
    assert!(!k.users.contains_key(&ALICE));
    // Another service's pseudo-user is protected.
    assert_eq!(refused(&s, &kill(YUSER)), Some(Refusal::Protected));
    let gline = |expire| {
        ev(
            SVC,
            20,
            Some(XUSER),
            Payload::GlineSet {
                session: XUSER,
                mask: "*@alice.example".into(),
                reason: "drones".into(),
                expire_ms: expire,
                lifetime_ms: 0,
                active: Some(true),
            },
        )
    };
    // Over the one hour cap.
    assert_eq!(refused(&s, &gline(20 + 2 * HOUR)), Some(Refusal::GlineCap));
    let mut g = s.clone();
    apply(&mut g, &gline(20 + HOUR));
    assert_eq!(g.glines.len(), 1);
    assert!(!g.users.contains_key(&ALICE), "the G-line removed alice");
    // Y's service has no gline scope.
    let mut y = gline(20 + HOUR);
    y.origin = o(SVC2);
    y.stamp.server = ServerId(SVC2);
    y.session = Some((YUSER, Generation(0)));
    if let Payload::GlineSet { session, .. } = &mut y.payload {
        *session = YUSER;
    }
    assert_eq!(refused(&s, &y), Some(Refusal::Scope(Scope::Gline)));
}

/// The same log applied on two nodes refuses the same events and ends in the same state; the log counts the refusals.
#[test]
fn refused_identically_on_two_nodes() {
    let events = vec![
        ev(
            SVC2,
            30,
            Some(ALICE),
            Payload::UserAccount {
                session: ALICE,
                account: "mallory".into(),
                id: 0,
                flags: None,
            },
        ),
        introduce(SVC, 31, OTHER, "Z", UserModes::default()),
        ev(
            SVC,
            32,
            Some(ALICE),
            Payload::UserAccount {
                session: ALICE,
                account: "alice".into(),
                id: 0,
                flags: None,
            },
        ),
    ];
    let mut a = base();
    let mut b = base();
    for e in &events {
        apply(&mut a, e);
    }
    for e in &events {
        apply(&mut b, e);
    }
    assert_eq!(a, b);
    assert_eq!(a.users[&ALICE].account.as_deref(), Some("alice"));
    assert!(!a.users.contains_key(&OTHER));

    let mut log = Log::new(State::genesis(Some(netconfig::public_key(&SECRET))));
    let mut setup = vec![
        ev(1, 1, None, Payload::ActivateRules { version: 7 }),
        signed(2, &config(1)),
        introduce(1, 3, ALICE, "alice", UserModes::default()),
    ];
    setup.extend(events.iter().cloned());
    let mut seqs: BTreeMap<u32, u64> = BTreeMap::new();
    for mut e in setup {
        let n = seqs.entry(e.origin.server.0).or_default();
        *n += 1;
        e.seq = *n;
        log.insert(e);
    }
    assert_eq!(log.counters().service_refused, 2);
    assert_eq!(log.state().users[&ALICE].account.as_deref(), Some("alice"));
}

/// A config that drops a scope takes it away from its position on: a G-line before it applies, one after is refused;
/// pseudo-users already there stay.
#[test]
fn a_config_change_moves_the_authority_at_its_position() {
    let mut s = base();
    let gline = |wall, mask: &str| {
        ev(
            SVC,
            wall,
            Some(XUSER),
            Payload::GlineSet {
                session: XUSER,
                mask: mask.into(),
                reason: "r".into(),
                expire_ms: wall + HOUR,
                lifetime_ms: 0,
                active: Some(true),
            },
        )
    };
    apply(&mut s, &gline(40, "*@a.example"));
    assert_eq!(s.glines.len(), 1);
    let mut c2 = config(2);
    c2.services[1] = ServiceGrant {
        scopes: c2.services[1].scopes.without(Scope::Gline),
        nicks: vec!["Q".into()],
        ..c2.services[1].clone()
    };
    apply(&mut s, &signed(41, &c2));
    assert_eq!(s.network.as_ref().map(|n| n.version), Some(2));
    let late = gline(42, "*@b.example");
    assert_eq!(refused(&s, &late), Some(Refusal::Scope(Scope::Gline)));
    apply(&mut s, &late);
    assert_eq!(s.glines.len(), 1);
    // X no longer fits `nicks` but stays.
    assert!(s.users.contains_key(&XUSER));
}

/// A restarted service's pseudo-users quit (IRCu's services split look); a partition without it removes them on the
/// other side.
#[test]
fn pseudo_users_go_with_their_service() {
    let s = base();
    let mut r = s.clone();
    apply(
        &mut r,
        &Event {
            origin: OriginId {
                server: ServerId(SVC),
                incarnation: Incarnation(2),
            },
            ..ev(
                SVC,
                50,
                None,
                Payload::ServerRestarted {
                    server: ServerId(SVC),
                    old_incarnation: Incarnation(1),
                },
            )
        },
    );
    assert!(!r.users.contains_key(&XUSER));
    assert!(r.users.contains_key(&YUSER) && r.users.contains_key(&ALICE));
    let mut p = s.clone();
    apply(
        &mut p,
        &ev(
            1,
            51,
            None,
            Payload::Partition {
                side: BTreeSet::from([ServerId(1), ServerId(2), ServerId(SVC2)]),
                cut: BTreeMap::new(),
            },
        ),
    );
    // The service's pseudo-users are soft until the Netsplit that ends the split of its server, which a service
    // member on the side emits like any node (it is a full replica).
    assert!(p.users.contains_key(&XUSER) && p.soft_split.contains_key(&ServerId(SVC)));
    apply(
        &mut p,
        &ev(
            SVC2,
            52,
            None,
            Payload::Netsplit {
                servers: BTreeSet::from([ServerId(SVC)]),
            },
        ),
    );
    assert!(!p.users.contains_key(&XUSER));
    assert!(p.users.contains_key(&YUSER));
}

/// A service member acting as its server (no pseudo-user): a forced mode within `channel.mode`, its bans set by the
/// server's name; `OPMODE`/`CLEARMODE` without their scopes refused; the same payload from an ordinary member changes
/// nothing.
#[test]
fn server_sourced_acts_within_the_grant() {
    let s = base();
    let act =
        |server: u32, act: ServiceAct| ev(server, 60, None, Payload::ServiceAct { act, by: None });
    let ban = ServiceAct::Mode {
        channel: "#chan".into(),
        changes: vec![
            ModeChange::Ban {
                mask: "*!*@bad.example".into(),
                on: true,
            },
            ModeChange::Op {
                target: ALICE,
                on: false,
            },
        ],
    };
    let mut a = s.clone();
    apply(&mut a, &act(SVC, ban.clone()));
    let chan = &a.channels["#chan"];
    assert_eq!(
        chan.bans.values().next().map(|b| b.set_by.as_str()),
        Some("s9.net")
    );
    assert!(!chan.members[&ALICE].op);
    let clear = ServiceAct::ClearMode {
        channel: "#chan".into(),
        modes: "b".into(),
    };
    assert_eq!(
        refused(&a, &act(SVC, clear.clone())),
        Some(Refusal::Scope(Scope::ChannelClearmode))
    );
    let opmode = ServiceAct::OpMode {
        channel: "#chan".into(),
        changes: Vec::new(),
    };
    assert_eq!(
        refused(&a, &act(SVC, opmode)),
        Some(Refusal::Scope(Scope::ChannelOpmode))
    );
    // From an ordinary member: nothing.
    let mut b = s.clone();
    apply(&mut b, &act(1, ban.clone()));
    assert_eq!(b, s);
}

/// Grants beside an `[sline]` table: the config carries both.
#[test]
fn grants_and_sline_round_trip() {
    let mut c = config(1);
    c.sline = Some(ircu3_core::sline::SlineConfig {
        hold_timeout: 30,
        hold_timeout_block: true,
    });
    let bytes = c.signing_bytes();
    assert_eq!(encoding::decode::<NetConfig>(&bytes), Ok(c.clone()));
    let mp = rmp_serde::to_vec_named(&c).expect("msgpack");
    assert_eq!(
        rmp_serde::from_slice::<NetConfig>(&mp).ok().as_ref(),
        Some(&c)
    );
}

/// At most one service member holds `sline`, the spam filter; `service::spam_filter` names it.
#[test]
fn one_spam_filter_at_most() {
    let mut c = config(1);
    assert!(service::spam_filter(&c).is_none());
    c.services[1].scopes = c.services[1].scopes.with(Scope::Sline);
    assert_eq!(c.check(), Ok(()));
    assert_eq!(service::spam_filter(&c).map(|m| m.id), Some(ServerId(SVC)));
    c.services[0].scopes = c.services[0].scopes.with(Scope::Sline);
    assert_eq!(
        c.check(),
        Err("more than one service member holds the sline scope")
    );
    // The new scopes have names and bits.
    assert_eq!(
        Scope::from_name("channel.invite"),
        Some(Scope::ChannelInvite)
    );
    assert_eq!(Scope::from_name("sline"), Some(Scope::Sline));
}

/// `base()` under config 2: X's grant adds `jupe`, `channel.invite` and `sline`, and the config has an `[sline]`
/// table.
fn wide() -> State {
    let mut s = base();
    let mut c = config(2);
    let x = c.services.iter_mut().find(|g| g.member == "s9").expect("x");
    x.scopes = x
        .scopes
        .with(Scope::Jupe)
        .with(Scope::ChannelInvite)
        .with(Scope::Sline);
    c.sline = Some(ircu3_core::sline::SlineConfig::default());
    apply(&mut s, &signed(10, &c));
    assert_eq!(s.network.as_ref().map(|n| n.version), Some(2));
    s
}

/// The server-sourced KILL, G-line, jupe, KICK, TOPIC, INVITE and S-line: applied within the grant with the server's
/// name as the setter, refused without the scope, never against a channel service.
#[test]
fn server_sourced_kill_gline_jupe_kick_topic_invite_sline() {
    use ircu3_core::sline::SlineTypes;
    let s = wide();
    let act = |server: u32, wall: u64, act: ServiceAct| {
        ev(server, wall, None, Payload::ServiceAct { act, by: None })
    };

    // KILL: alice goes; X (`+k`) and Y's pseudo-user are protected; Y has no user.kill.
    let kill = |target| ServiceAct::Kill {
        target,
        reason: "drone".into(),
    };
    let mut k = s.clone();
    apply(&mut k, &act(SVC, 20, kill(ALICE)));
    assert!(!k.users.contains_key(&ALICE));
    assert!(!k.channels.contains_key("#chan"), "its only member is gone");
    assert_eq!(
        refused(&s, &act(SVC, 20, kill(XUSER))),
        Some(Refusal::Protected)
    );
    assert_eq!(
        refused(&s, &act(SVC, 20, kill(YUSER))),
        Some(Refusal::Protected)
    );
    assert_eq!(
        refused(&s, &act(SVC2, 20, kill(ALICE))),
        Some(Refusal::Scope(Scope::UserKill))
    );

    // G-line: every mask form, the cap, deactivation as removal, `None` modifies.
    let gline = |mask: &str, expire_ms, active| ServiceAct::Gline {
        mask: mask.into(),
        reason: "drones".into(),
        expire_ms,
        lifetime_ms: 0,
        active,
    };
    assert_eq!(
        refused(&s, &act(SVC, 20, gline("*@x", 20 + 2 * HOUR, Some(true)))),
        Some(Refusal::GlineCap)
    );
    let mut g = s.clone();
    for mask in [
        "*@alice.example",
        "*@10.0.0.0/8",
        "$Rbad?realname",
        "#badchan",
    ] {
        apply(&mut g, &act(SVC, 20, gline(mask, 20 + HOUR, Some(true))));
    }
    assert_eq!(g.glines.len(), 4);
    assert!(g.glines.values().all(|l| l.active && l.set_by == "s9.net"));
    assert!(!g.users.contains_key(&ALICE), "the G-line removed alice");
    apply(&mut g, &act(SVC, 30, gline("*@10.0.0.0/8", 0, Some(false))));
    let off = g
        .glines
        .values()
        .find(|l| l.addr.is_some())
        .expect("ip g-line kept");
    assert!(!off.active, "deactivated, not destroyed");
    let mut modified = ServiceAct::Gline {
        mask: "*@10.0.0.0/8".into(),
        reason: "new reason".into(),
        expire_ms: 0,
        lifetime_ms: 0,
        active: None,
    };
    apply(&mut g, &act(SVC, 40, modified.clone()));
    let l = g.glines.values().find(|l| l.addr.is_some()).expect("kept");
    assert!(!l.active, "a modification keeps the activity");
    assert_eq!(l.reason, "new reason");
    if let ServiceAct::Gline { active, .. } = &mut modified {
        *active = Some(true);
    }
    assert_eq!(
        refused(&s, &act(SVC2, 20, modified)),
        Some(Refusal::Scope(Scope::Gline))
    );

    // Jupe: set, deactivate (reason and expiry kept), a mesh member never, deactivating none changes nothing.
    let jupe = |server: &str, active| ServiceAct::Jupe {
        server: server.into(),
        reason: "juped".into(),
        expire_ms: 20 + HOUR,
        active,
    };
    let mut j = s.clone();
    apply(&mut j, &act(SVC, 20, jupe("evil.example.net", true)));
    let rec = &j.jupes["evil.example.net"];
    assert!(rec.active);
    assert_eq!(rec.set_by, "s9.net");
    apply(
        &mut j,
        &act(
            SVC,
            30,
            ServiceAct::Jupe {
                server: "evil.example.net".into(),
                reason: "other".into(),
                expire_ms: 30 + 2 * HOUR,
                active: false,
            },
        ),
    );
    let rec = &j.jupes["evil.example.net"];
    assert!(!rec.active);
    assert_eq!((rec.reason.as_str(), rec.expire_ms), ("juped", 20 + HOUR));
    let before = j.clone();
    apply(&mut j, &act(SVC, 40, jupe("none.example.net", false)));
    apply(&mut j, &act(SVC, 40, jupe("s1", true)));
    assert_eq!(j.jupes, before.jupes);
    assert_eq!(
        refused(&s, &act(SVC2, 20, jupe("evil.example.net", true))),
        Some(Refusal::Scope(Scope::Jupe))
    );

    // KICK: not of a channel service.
    let mut c = s.clone();
    apply(
        &mut c,
        &ev(
            SVC,
            20,
            Some(XUSER),
            Payload::ChannelJoin {
                session: XUSER,
                channel: "#chan".into(),
                key: None,
            },
        ),
    );
    let kick = |target| ServiceAct::Kick {
        channel: "#chan".into(),
        target,
        reason: "bye".into(),
    };
    assert_eq!(
        refused(&c, &act(SVC, 30, kick(XUSER))),
        Some(Refusal::Protected)
    );
    apply(&mut c, &act(SVC, 30, kick(ALICE)));
    assert!(!c.channels["#chan"].members.contains_key(&ALICE));
    assert!(c.channels["#chan"].members.contains_key(&XUSER));

    // TOPIC by the server's name; INVITE onto the list; Y has neither scope.
    let mut t = s.clone();
    let topic = ServiceAct::Topic {
        channel: "#chan".into(),
        text: "welcome".into(),
    };
    apply(&mut t, &act(SVC, 20, topic.clone()));
    let tp = t.channels["#chan"].topic.as_ref().expect("topic");
    assert_eq!(
        (tp.text.as_str(), tp.set_by.as_str()),
        ("welcome", "s9.net")
    );
    let invite = ServiceAct::Invite {
        channel: "#chan".into(),
        target: YUSER,
    };
    apply(&mut t, &act(SVC, 30, invite.clone()));
    assert!(t.channels["#chan"].invites.contains(&YUSER));
    assert_eq!(
        refused(&s, &act(SVC2, 20, topic)),
        Some(Refusal::Scope(Scope::ChannelTopic))
    );
    assert_eq!(
        refused(&s, &act(SVC2, 20, invite)),
        Some(Refusal::Scope(Scope::ChannelInvite))
    );

    // S-line: set by the spam filter's server, ordered by the act's stamp; refused without the scope, without the
    // table, or with a malformed pattern.
    let sline = |pattern: &str, active| ServiceAct::Sline {
        pattern: pattern.into(),
        active,
        expire: 0,
        types: SlineTypes::ALL,
    };
    let mut l = s.clone();
    apply(&mut l, &act(SVC, 20, sline("buy (.*)", true)));
    apply(&mut l, &act(SVC, 21, sline("buy (.*)", false)));
    let rec = &l.slines["buy (.*)"];
    assert!(!rec.active, "a later act in the same second applies");
    assert_eq!(rec.set_by, "s9.net");
    assert_eq!(
        refused(&s, &act(SVC, 20, sline("", true))),
        Some(Refusal::Malformed)
    );
    assert_eq!(
        refused(&s, &act(SVC2, 20, sline("x", true))),
        Some(Refusal::Scope(Scope::Sline))
    );
    assert_eq!(
        refused(&base(), &act(SVC, 20, sline("x", true))),
        Some(Refusal::Scope(Scope::Sline))
    );
    let mut off = config(3);
    off.services[1].scopes = off.services[1].scopes.with(Scope::Sline);
    let mut n = base();
    apply(&mut n, &signed(10, &off));
    assert_eq!(
        refused(&n, &act(SVC, 20, sline("x", true))),
        Some(Refusal::SlinesOff)
    );

    // From an ordinary member, none of them changes anything.
    let mut o = s.clone();
    for a in [
        kill(ALICE),
        gline("*@alice.example", 20 + HOUR, Some(true)),
        jupe("evil.example.net", true),
        kick(ALICE),
        sline("x", true),
    ] {
        apply(&mut o, &act(1, 20, a));
    }
    assert_eq!(o, s);
}

/// A pseudo-user's `INVITE` with `channel.invite` needs no channel operator status; without the scope it is an
/// ordinary invite (the ordinary rules refuse a non-member).
#[test]
fn pseudo_user_invites_with_the_scope() {
    let invite = ev(
        SVC,
        20,
        Some(XUSER),
        Payload::ChannelInvite {
            session: XUSER,
            channel: "#chan".into(),
            target: YUSER,
        },
    );
    let mut s = wide();
    apply(&mut s, &invite);
    assert!(s.channels["#chan"].invites.contains(&YUSER));
    let mut b = base();
    apply(&mut b, &invite);
    assert!(!b.channels["#chan"].invites.contains(&YUSER));
}

/// The connect time is the introduction's stamp, and a nick change keeps it.
#[test]
fn connect_time_is_replicated() {
    let mut s = base();
    assert_eq!(s.users[&ALICE].connected_ms, 2);
    apply(
        &mut s,
        &ev(
            1,
            50,
            Some(ALICE),
            Payload::NickChange {
                session: ALICE,
                nick: "alice2".into(),
            },
        ),
    );
    assert_eq!(s.users[&ALICE].nick, "alice2");
    assert_eq!(s.users[&ALICE].connected_ms, 2);
}

/// `user.opmode` needs a non-empty `oper_classes` list, every entry a class of the config, without duplicates and at
/// most `MAX_GRANT_OPER_CLASSES` long; a list without the scope is allowed.
#[test]
fn config_checks_the_oper_classes() {
    let with = |scope: bool, classes: &[&str]| {
        let mut c = config(1);
        let x = &mut c.services[1];
        if scope {
            x.scopes = x.scopes.with(Scope::UserOpmode);
        }
        x.oper_classes = classes.iter().map(|c| c.to_string()).collect();
        c.check()
    };
    assert_eq!(with(true, &["oper"]), Ok(()));
    assert_eq!(
        with(true, &["oper", "admin", "helper"]),
        Ok(()),
        "any order: the first is the default"
    );
    assert_eq!(with(false, &["helper"]), Ok(()));
    assert_eq!(with(false, &[]), Ok(()));
    assert_eq!(
        with(true, &[]),
        Err("service with the user.opmode scope has no oper_classes")
    );
    for classes in [&["nope"][..], &["oper", "nope"]] {
        assert_eq!(
            with(true, classes),
            Err("service oper_classes names a class the config does not define")
        );
    }
    assert_eq!(
        with(false, &["nope"]),
        Err("service oper_classes names a class the config does not define")
    );
    assert_eq!(
        with(true, &["oper", "admin", "oper"]),
        Err("service oper_classes names a class twice")
    );
    let many: Vec<String> = (0..=service::MAX_GRANT_OPER_CLASSES)
        .map(|i| format!("c{i}"))
        .collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(with(true, &refs), Err("too many service oper_classes"));
    assert_eq!(Scope::from_name("user.opmode"), Some(Scope::UserOpmode));
    assert_eq!(Scope::UserOpmode as u32, 19, "the next bit");
    // The field is the grant's last: JSON names it, every format round-trips it.
    let mut c = config(1);
    c.services[1].scopes = c.services[1].scopes.with(Scope::UserOpmode);
    c.services[1].oper_classes = vec!["oper".into(), "admin".into()];
    let json = serde_json::to_value(&c).expect("json");
    assert_eq!(
        json["services"][1]["oper_classes"],
        serde_json::json!(["oper", "admin"])
    );
    assert_eq!(json["services"][1]["scopes"][7], "user.opmode");
    assert_eq!(
        serde_json::from_value::<NetConfig>(json).ok().as_ref(),
        Some(&c)
    );
    assert_eq!(encoding::decode::<NetConfig>(&c.signing_bytes()), Ok(c));
}

/// `base()` under config 2: X's grant adds `user.opmode` with the classes `helper` (the default) and `admin`.
fn opmode_world() -> State {
    let mut s = base();
    let mut c = config(2);
    let x = c.services.iter_mut().find(|g| g.member == "s9").expect("x");
    x.scopes = x.scopes.with(Scope::UserOpmode);
    x.oper_classes = vec!["helper".into(), "admin".into()];
    apply(&mut s, &signed(10, &c));
    assert_eq!(s.network.as_ref().map(|n| n.version), Some(2));
    s
}

/// From rules 2 (`rules::OPMODE_WITHOUT_CLASS_RULES`) a `user.opmode` grant may list no operator classes: the config
/// is well formed and applies, and the service may set `+x` and take `+o` away but not give it (`OPMODE +o` finds no
/// class). Below it such a config is refused, by the check and by `apply`.
#[test]
fn user_opmode_without_classes_from_rules_2() {
    use ircu3_core::p10::UserOpMode;
    use ircu3_core::rules;
    assert_eq!(rules::OPMODE_WITHOUT_CLASS_RULES, 2);
    assert!(!rules::opmode_without_class(1) && rules::opmode_without_class(2));
    let mut c = config(2);
    let x = c.services.iter_mut().find(|g| g.member == "s9").expect("x");
    x.scopes = x.scopes.with(Scope::UserOpmode);
    x.oper_classes.clear();
    let why = "service with the user.opmode scope has no oper_classes";
    assert_eq!(c.check(), Err(why), "check is at rules 1");
    assert_eq!(c.check_at(1), Err(why));
    assert_eq!(c.check_at(2), Ok(()));
    let sig = c.sign(&SECRET);
    assert_eq!(
        netconfig::accepts_signed(None, &c, &sig, 1),
        Err(netconfig::Rejection::Invalid(why))
    );
    assert_eq!(netconfig::accepts_signed(None, &c, &sig, 2), Ok(()));

    // Rules 1: the config does not apply.
    let mut one = base();
    assert_eq!(one.rules_version, 1);
    apply(&mut one, &signed(10, &c));
    assert_eq!(one.network.as_ref().map(|n| n.version), Some(1));

    // Rules 2: it applies, and its chain verifies at the state's rules version (not at rules 1).
    let mut s = base();
    s.rules_version = 2;
    apply(&mut s, &signed(10, &c));
    assert_eq!(s.network.as_ref().map(|n| n.version), Some(2));
    assert!(s.chain_rooted_at(Some(netconfig::public_key(&SECRET))));
    assert!(netconfig::verify_chain(&s.network_chain, 1).is_err());

    let act = |wall: u64, mode| {
        ev(
            SVC,
            wall,
            None,
            Payload::ServiceAct {
                act: ServiceAct::UserOpMode {
                    target: ALICE,
                    mode,
                    class: None,
                },
                by: None,
            },
        )
    };
    // +o: no class to give.
    assert_eq!(
        refused(&s, &act(20, UserOpMode::Oper)),
        Some(Refusal::OperClass)
    );
    assert_eq!(Refusal::OperClass.to_string(), "operator class not granted");
    let mut n = s.clone();
    apply(&mut n, &act(20, UserOpMode::Oper));
    assert_eq!(n, s, "a refused act changes nothing");
    // +x for a user with an account.
    apply(
        &mut s,
        &ev(
            SVC,
            21,
            None,
            Payload::UserAccount {
                session: ALICE,
                account: "alice".into(),
                id: 1,
                flags: None,
            },
        ),
    );
    assert_eq!(refused(&s, &act(22, UserOpMode::HideHost)), None);
    apply(&mut s, &act(22, UserOpMode::HideHost));
    assert!(s.users[&ALICE].umodes.hidden_host);
    // -o removes an operator grant of any source.
    let own = oper::OperGrant::Oper {
        class: "admin".into(),
        scope: None,
        entry: "alice".into(),
        node: ServerId(1),
    };
    apply(
        &mut s,
        &ev(
            1,
            23,
            Some(ALICE),
            Payload::UserMode {
                session: ALICE,
                changes: vec![UserModeChange::Oper { grant: own.clone() }],
            },
        ),
    );
    assert_eq!(s.users[&ALICE].oper, Some(own));
    assert_eq!(refused(&s, &act(24, UserOpMode::Deoper)), None);
    apply(&mut s, &act(24, UserOpMode::Deoper));
    assert_eq!(s.users[&ALICE].oper, None);
}

/// The server-sourced user `OPMODE`: `+o` grants the grant's class as a service grant (an operator keeps its own),
/// `-o` removes any grant, `+x` needs an account; refused without the scope, for the service's own pseudo-users, for
/// P10 users and without a class. Another service's pseudo-user is an ordinary target.
#[test]
fn server_sourced_user_opmode() {
    use ircu3_core::oper::OperGrant;
    use ircu3_core::p10::{ClientNumeric, ForeignUser, ServerNumeric, UserOpMode};
    let s = opmode_world();
    let act = |server: u32, wall: u64, target, mode| {
        ev(
            server,
            wall,
            None,
            Payload::ServiceAct {
                act: ServiceAct::UserOpMode {
                    target,
                    mode,
                    class: None,
                },
                by: None,
            },
        )
    };
    let helper = Some(OperGrant::ServiceMember {
        class: "helper".into(),
        by: ServerId(SVC),
    });

    // +o and -o.
    let mut a = s.clone();
    apply(&mut a, &act(SVC, 20, ALICE, UserOpMode::Oper));
    assert_eq!(a.users[&ALICE].oper, helper);
    assert!(!a.users[&ALICE].umodes.wallops, "only +o in the state");
    let mut b = s.clone();
    apply(&mut b, &act(SVC, 20, ALICE, UserOpMode::Oper));
    assert_eq!(a, b, "every node alike");
    apply(&mut a, &act(SVC, 21, ALICE, UserOpMode::Deoper));
    assert_eq!(a.users[&ALICE].oper, None);
    // Another service's pseudo-user is no protected target.
    let mut y = s.clone();
    apply(&mut y, &act(SVC, 20, YUSER, UserOpMode::Oper));
    assert_eq!(y.users[&YUSER].oper, helper);

    // An operator keeps its grant at +o; -o removes it whatever its source.
    let own = OperGrant::Oper {
        class: "admin".into(),
        scope: None,
        entry: "alice".into(),
        node: ServerId(1),
    };
    let mut op = s.clone();
    apply(
        &mut op,
        &ev(
            1,
            20,
            Some(ALICE),
            Payload::UserMode {
                session: ALICE,
                changes: vec![UserModeChange::Oper { grant: own.clone() }],
            },
        ),
    );
    assert_eq!(op.users[&ALICE].oper, Some(own.clone()));
    apply(&mut op, &act(SVC, 21, ALICE, UserOpMode::Oper));
    assert_eq!(op.users[&ALICE].oper, Some(own));
    apply(&mut op, &act(SVC, 22, ALICE, UserOpMode::Deoper));
    assert_eq!(op.users[&ALICE].oper, None);

    // +x only for a user with an account.
    let mut x = s.clone();
    apply(&mut x, &act(SVC, 20, ALICE, UserOpMode::HideHost));
    assert!(!x.users[&ALICE].umodes.hidden_host);
    apply(
        &mut x,
        &ev(
            SVC,
            21,
            None,
            Payload::UserAccount {
                session: ALICE,
                account: "alice".into(),
                id: 1,
                flags: None,
            },
        ),
    );
    apply(&mut x, &act(SVC, 22, ALICE, UserOpMode::HideHost));
    assert!(x.users[&ALICE].umodes.hidden_host);

    // Refusals: Y has no scope; X's own pseudo-user; a P10 user; a grant without a class.
    assert_eq!(
        refused(&s, &act(SVC2, 20, ALICE, UserOpMode::Oper)),
        Some(Refusal::Scope(Scope::UserOpmode))
    );
    let mut n = s.clone();
    apply(&mut n, &act(SVC2, 20, ALICE, UserOpMode::Oper));
    assert_eq!(n, s, "a refused act changes nothing");
    for mode in [UserOpMode::Oper, UserOpMode::Deoper, UserOpMode::HideHost] {
        assert_eq!(
            refused(&s, &act(SVC, 20, XUSER, mode)),
            Some(Refusal::OwnPseudoUser)
        );
    }
    let mut p10 = s.clone();
    p10.p10.users.insert(
        ALICE,
        ForeignUser {
            server: ServerNumeric(3),
            numeric: ClientNumeric(1),
        },
    );
    assert_eq!(
        refused(&p10, &act(SVC, 20, ALICE, UserOpMode::Deoper)),
        Some(Refusal::P10User)
    );
    let mut classless = s.clone();
    if let Some(n) = classless.network.as_mut() {
        n.services[1].oper_classes.clear();
    }
    assert_eq!(
        refused(&classless, &act(SVC, 20, ALICE, UserOpMode::Oper)),
        Some(Refusal::OperClass)
    );
    assert_eq!(
        refused(&classless, &act(SVC, 20, ALICE, UserOpMode::Deoper)),
        None,
        "-o needs no class"
    );
    // From an ordinary member: nothing.
    let mut m = s.clone();
    apply(&mut m, &act(1, 20, ALICE, UserOpMode::Oper));
    assert_eq!(m, s);
}

/// The act's class: `None` gives the grant's first class, a named class of the grant gives that one, any other class
/// is refused (`OperClass`), and a class on `-o` or `+x` is malformed. A second `+o` of the same member re-classes the
/// grant it gave; another member's grant, a services login grant and an `OPER` grant are kept.
#[test]
fn user_opmode_classes() {
    use ircu3_core::oper::OperGrant;
    use ircu3_core::p10::UserOpMode;
    let mut s = opmode_world();
    // Y also holds user.opmode, with class `oper`.
    let mut c = s.network.clone().expect("config");
    c.version = 3;
    let y = c
        .services
        .iter_mut()
        .find(|g| g.member == "s10")
        .expect("y");
    y.scopes = y.scopes.with(Scope::UserOpmode);
    y.oper_classes = vec!["oper".into()];
    apply(&mut s, &signed(11, &c));
    assert_eq!(s.network.as_ref().map(|n| n.version), Some(3));
    let act = |server: u32, wall: u64, mode, class: Option<&str>| {
        ev(
            server,
            wall,
            None,
            Payload::ServiceAct {
                act: ServiceAct::UserOpMode {
                    target: ALICE,
                    mode,
                    class: class.map(str::to_string),
                },
                by: None,
            },
        )
    };
    let member_grant = |class: &str, by: u32| {
        Some(OperGrant::ServiceMember {
            class: class.into(),
            by: ServerId(by),
        })
    };

    // The default class, and an allowed class named.
    let mut d = s.clone();
    apply(&mut d, &act(SVC, 20, UserOpMode::Oper, None));
    assert_eq!(d.users[&ALICE].oper, member_grant("helper", SVC));
    let mut named = s.clone();
    apply(&mut named, &act(SVC, 20, UserOpMode::Oper, Some("admin")));
    assert_eq!(named.users[&ALICE].oper, member_grant("admin", SVC));
    let mut first = s.clone();
    apply(&mut first, &act(SVC, 20, UserOpMode::Oper, Some("helper")));
    assert_eq!(
        first.users[&ALICE].oper, d.users[&ALICE].oper,
        "naming the default is the default"
    );

    // A class the grant does not allow: refused, whether the config defines it or not; nothing changes.
    for class in ["oper", "nope"] {
        assert_eq!(
            refused(&s, &act(SVC, 20, UserOpMode::Oper, Some(class))),
            Some(Refusal::OperClass),
            "{class}"
        );
        let mut n = s.clone();
        apply(&mut n, &act(SVC, 20, UserOpMode::Oper, Some(class)));
        assert_eq!(n.users[&ALICE].oper, None, "{class}: refused");
    }
    // A class on -o or +x.
    for mode in [UserOpMode::Deoper, UserOpMode::HideHost] {
        assert_eq!(
            refused(&s, &act(SVC, 20, mode, Some("helper"))),
            Some(Refusal::Malformed)
        );
    }

    // Re-class by the same member: helper -> admin -> helper; the default re-classes too.
    let mut r = d.clone();
    apply(&mut r, &act(SVC, 21, UserOpMode::Oper, Some("admin")));
    assert_eq!(r.users[&ALICE].oper, member_grant("admin", SVC));
    apply(&mut r, &act(SVC, 22, UserOpMode::Oper, None));
    assert_eq!(r.users[&ALICE].oper, member_grant("helper", SVC));
    apply(&mut r, &act(SVC, 23, UserOpMode::Oper, Some("helper")));
    assert_eq!(r.users[&ALICE].oper, member_grant("helper", SVC));

    // Another member's grant is kept, both ways.
    let mut other = s.clone();
    apply(&mut other, &act(SVC2, 20, UserOpMode::Oper, None));
    assert_eq!(other.users[&ALICE].oper, member_grant("oper", SVC2));
    apply(&mut other, &act(SVC, 21, UserOpMode::Oper, Some("admin")));
    assert_eq!(other.users[&ALICE].oper, member_grant("oper", SVC2));
    let mut back = r.clone();
    apply(&mut back, &act(SVC2, 24, UserOpMode::Oper, None));
    assert_eq!(back.users[&ALICE].oper, member_grant("helper", SVC));

    // A services login grant and an OPER grant are kept.
    let grants = [
        OperGrant::Service {
            class: "helper".into(),
            scope: None,
        },
        OperGrant::Oper {
            class: "oper".into(),
            scope: None,
            entry: "alice".into(),
            node: ServerId(1),
        },
    ];
    for grant in grants {
        let mut g = s.clone();
        apply(
            &mut g,
            &ev(
                1,
                20,
                Some(ALICE),
                Payload::UserMode {
                    session: ALICE,
                    changes: vec![UserModeChange::Oper {
                        grant: grant.clone(),
                    }],
                },
            ),
        );
        assert_eq!(g.users[&ALICE].oper, Some(grant.clone()));
        apply(&mut g, &act(SVC, 21, UserOpMode::Oper, Some("admin")));
        assert_eq!(g.users[&ALICE].oper, Some(grant));
    }

    // A member's grant only comes from its act: a node's `UserMode` carrying one is refused.
    let mut forged = s.clone();
    apply(
        &mut forged,
        &ev(
            1,
            20,
            Some(ALICE),
            Payload::UserMode {
                session: ALICE,
                changes: vec![UserModeChange::Oper {
                    grant: OperGrant::ServiceMember {
                        class: "admin".into(),
                        by: ServerId(SVC),
                    },
                }],
            },
        ),
    );
    assert_eq!(forged.users[&ALICE].oper, None);
}

/// `base()` under config `version` with X's grant changed by `f`.
fn regranted(s: &State, wall: u64, version: u64, f: impl FnOnce(&mut ServiceGrant)) -> State {
    let mut s = s.clone();
    let mut c = config(version);
    f(c.services.iter_mut().find(|g| g.member == "s9").expect("x"));
    apply(&mut s, &signed(wall, &c));
    assert_eq!(s.network.as_ref().map(|n| n.version), Some(version));
    s
}

/// A pseudo-user introduced `+o`: a shown operator mode the grant's `umodes` must list (`o`), never an operator
/// grant and never a privilege. An ordinary member's introduction never carries it; `-o` clears it; it goes with the
/// pseudo-user when the service restarts.
#[test]
fn pseudo_user_operator_mode() {
    use ircu3_core::rules;
    let s = base();
    let po = UserModes {
        pseudo_oper: true,
        ..UserModes::default()
    };
    // X's umodes are `ik`: no `o`.
    assert_eq!(
        refused(&s, &introduce(SVC, 10, OTHER, "X2", po)),
        Some(Refusal::Umode)
    );
    let g = regranted(&s, 10, 2, |x| x.umodes = "iko".into());
    let e = introduce(SVC, 11, OTHER, "X2", po);
    assert_eq!(refused(&g, &e), None);
    let mut g = g;
    apply(&mut g, &e);
    let u = &g.users[&OTHER];
    assert!(u.umodes.pseudo_oper && u.shows_oper());
    assert_eq!(u.oper, None, "no operator grant");
    assert_eq!(rules::oper_authority(&g, u), None, "no privilege");
    assert!(!g.users[&XUSER].shows_oper());

    // An ordinary member's introduction drops the flag.
    let bob = SessionId(0x99);
    let mut n = g.clone();
    apply(&mut n, &introduce(1, 12, bob, "bob", po));
    assert!(!n.users[&bob].umodes.pseudo_oper && !n.users[&bob].shows_oper());

    // `-o` from the service clears it.
    let mut d = g.clone();
    apply(
        &mut d,
        &ev(
            SVC,
            12,
            Some(OTHER),
            Payload::UserMode {
                session: OTHER,
                changes: vec![UserModeChange::Deoper],
            },
        ),
    );
    assert!(!d.users[&OTHER].shows_oper());

    // Its `+o` gives no authority: without `user.kill` and `gline` its KILL and G-line are refused.
    let mut weak = regranted(&g, 13, 3, |x| {
        x.umodes = "iko".into();
        x.scopes = x.scopes.without(Scope::UserKill).without(Scope::Gline);
    });
    let kill = ev(
        SVC,
        14,
        Some(OTHER),
        Payload::UserKill {
            session: OTHER,
            target: ALICE,
            reason: "x".into(),
        },
    );
    assert_eq!(refused(&weak, &kill), Some(Refusal::Scope(Scope::UserKill)));
    let gline = ev(
        SVC,
        14,
        Some(OTHER),
        Payload::GlineSet {
            session: OTHER,
            mask: "*@alice.example".into(),
            reason: "x".into(),
            expire_ms: 14 + HOUR,
            lifetime_ms: 0,
            active: Some(true),
        },
    );
    assert_eq!(refused(&weak, &gline), Some(Refusal::Scope(Scope::Gline)));
    let before = weak.clone();
    apply(&mut weak, &kill);
    apply(&mut weak, &gline);
    assert_eq!(weak.users, before.users, "refused: nobody goes");
    assert_eq!(weak.glines, before.glines, "refused: no G-line");

    // A restart of the service takes it away like any pseudo-user.
    let mut r = g.clone();
    apply(
        &mut r,
        &Event {
            origin: OriginId {
                server: ServerId(SVC),
                incarnation: Incarnation(2),
            },
            ..ev(
                SVC,
                50,
                None,
                Payload::ServerRestarted {
                    server: ServerId(SVC),
                    old_incarnation: Incarnation(1),
                },
            )
        },
    );
    assert!(!r.users.contains_key(&OTHER));
}

/// A service act with a source pseudo-user (`by`): authorised by the grant's scopes alone, refused once the scope is
/// gone, refused when `by` is not a live pseudo-user of the acting member; the G-line's and topic's setter is the
/// pseudo-user.
#[test]
fn service_acts_by_a_pseudo_user() {
    let s = wide();
    let act = |wall: u64, by: Option<SessionId>, act: ServiceAct| {
        ev(SVC, wall, None, Payload::ServiceAct { act, by })
    };
    let kill = || ServiceAct::Kill {
        target: ALICE,
        reason: "drone".into(),
    };
    let e = act(20, Some(XUSER), kill());
    assert_eq!(refused(&s, &e), None);
    let mut k = s.clone();
    apply(&mut k, &e);
    assert!(!k.users.contains_key(&ALICE));

    // Another member's pseudo-user, an ordinary user, an unknown session.
    for by in [YUSER, ALICE, SessionId(0x4242)] {
        let e = act(20, Some(by), kill());
        assert_eq!(refused(&s, &e), Some(Refusal::NotOwn), "{by:?}");
        let mut t = s.clone();
        apply(&mut t, &e);
        assert_eq!(t.users, s.users, "refused: nobody goes");
    }

    // The scope removed by a new config: refused from then on.
    let weak = regranted(&s, 15, 3, |x| {
        x.scopes = x.scopes.without(Scope::UserKill);
    });
    assert_eq!(
        refused(&weak, &act(20, Some(XUSER), kill())),
        Some(Refusal::Scope(Scope::UserKill))
    );

    // The G-line's setter is the pseudo-user's nick, as for its own `GLINE`.
    let mut g = s.clone();
    apply(
        &mut g,
        &act(
            20,
            Some(XUSER),
            ServiceAct::Gline {
                mask: "*@alice.example".into(),
                reason: "drones".into(),
                expire_ms: 20 + HOUR,
                lifetime_ms: 0,
                active: Some(true),
            },
        ),
    );
    assert_eq!(g.glines.len(), 1);
    assert!(g.glines.values().all(|l| l.set_by == "X"));

    // The topic's setter is `nick!user@host`.
    let mut t = s.clone();
    apply(
        &mut t,
        &act(
            20,
            Some(XUSER),
            ServiceAct::Topic {
                channel: "#chan".into(),
                text: "hello".into(),
            },
        ),
    );
    let topic = t.channels["#chan"].topic.as_ref().expect("topic");
    assert_eq!(topic.set_by, "X!X@X.example");
}

/// `channel.join`: with it, a pseudo-user's JOIN skips the checks of an existing channel (here `+i`, `+k`, `+l` at
/// its limit, `+r`, `+Z` and a ban matching it), as ircu2's `ms_join`; without it, the ordinary rules refuse it. A
/// channel a pseudo-user creates gives it ops, with or without the scope.
#[test]
fn pseudo_user_joins_with_channel_join() {
    let mut s = base();
    let locked = vec![
        ModeChange::Flag {
            flag: ChanFlag::InviteOnly,
            on: true,
        },
        ModeChange::Key(Some("sesame".into())),
        ModeChange::Limit(Some(1)),
        ModeChange::Flag {
            flag: ChanFlag::RegOnly,
            on: true,
        },
        ModeChange::Flag {
            flag: ChanFlag::TlsOnly,
            on: true,
        },
        ModeChange::Ban {
            mask: "*!*@X.example".into(),
            on: true,
        },
    ];
    apply(
        &mut s,
        &ev(
            1,
            8,
            Some(ALICE),
            Payload::ChannelMode {
                session: ALICE,
                channel: "#chan".into(),
                changes: locked,
            },
        ),
    );
    let chan = &s.channels["#chan"];
    assert!(chan.modes.invite_only && chan.modes.reg_only && chan.modes.tls_only);
    assert_eq!(chan.modes.limit, Some(1));
    assert_eq!(chan.bans.len(), 1);
    let join = |wall: u64, channel: &str| {
        ev(
            SVC,
            wall,
            Some(XUSER),
            Payload::ChannelJoin {
                session: XUSER,
                channel: channel.into(),
                key: None,
            },
        )
    };

    // Without the scope: no service refusal, and apply's ordinary rules keep it out.
    assert_eq!(refused(&s, &join(20, "#chan")), None);
    let mut without = s.clone();
    apply(&mut without, &join(20, "#chan"));
    assert!(!without.channels["#chan"].members.contains_key(&XUSER));

    // With it, in the grant at the event's position.
    let with = regranted(&s, 10, 2, |x| x.scopes = x.scopes.with(Scope::ChannelJoin));
    let mut joined = with.clone();
    apply(&mut joined, &join(20, "#chan"));
    let m = joined.channels["#chan"].members.get(&XUSER).copied();
    assert_eq!(m.map(|m| m.op), Some(false), "joined, not opped");
    assert!(joined.users[&XUSER].channels.contains("#chan"));

    // A channel it creates gives it ops, with or without the scope (a services `CREATE`).
    for state in [&s, &with] {
        let mut c = state.clone();
        apply(&mut c, &join(21, "#new"));
        let chan = &c.channels["#new"];
        assert_eq!(chan.members.get(&XUSER).map(|m| m.op), Some(true));
    }
    // An ordinary user still gets them.
    let mut c = s.clone();
    apply(
        &mut c,
        &ev(
            1,
            21,
            Some(ALICE),
            Payload::ChannelJoin {
                session: ALICE,
                channel: "#mine".into(),
                key: None,
            },
        ),
    );
    assert_eq!(
        c.channels["#mine"].members.get(&ALICE).map(|m| m.op),
        Some(true)
    );
}

fn with_tls(mut e: Event, on: bool) -> Event {
    if let Payload::UserIntroduce { tls, .. } = &mut e.payload {
        *tls = on;
    }
    e
}

/// A service introduce carries `tls` (`+z`) or not, with no grant letter: a pseudo-user's only connection is its
/// service member's mesh link, mutual TLS. `+z` comes only from `tls`, never from `umodes`, for a pseudo-user and an
/// ordinary user alike.
#[test]
fn pseudo_user_tls_is_the_services_choice() {
    let s = base();
    assert!(!x_grant().umodes.contains('z'));
    // On: accepted though the grant lists no `z`.
    let on = with_tls(introduce(SVC, 10, OTHER, "X2", UserModes::default()), true);
    assert_eq!(refused(&s, &on), None);
    let mut a = s.clone();
    apply(&mut a, &on);
    assert!(a.users[&OTHER].umodes.tls);
    // Off: no `+z`.
    let off = introduce(SVC, 10, OTHER, "X2", UserModes::default());
    assert_eq!(refused(&s, &off), None);
    let mut b = s.clone();
    apply(&mut b, &off);
    assert!(b.users.contains_key(&OTHER) && !b.users[&OTHER].umodes.tls);
    // `+z` in a service's user modes is still an ungranted letter.
    let z = UserModes {
        tls: true,
        ..UserModes::default()
    };
    assert_eq!(
        refused(&s, &introduce(SVC, 10, OTHER, "X2", z)),
        Some(Refusal::Umode)
    );
    // An ordinary introduce gets no `+z` from its user modes.
    let mut c = s.clone();
    apply(&mut c, &introduce(1, 10, OTHER, "carol", z));
    assert!(c.users.contains_key(&OTHER) && !c.users[&OTHER].umodes.tls);
}

/// `base()` with alice's `#old` created at TS 5000 (alice op, bob voiced, `+m`, a ban, a topic) and X's grant given
/// `scopes` besides its own.
fn burst_world(scopes: &[Scope]) -> State {
    let mut s = regranted(&base(), 10, 2, |x| {
        for scope in scopes {
            x.scopes = x.scopes.with(*scope);
        }
    });
    apply(
        &mut s,
        &introduce(1, 4_000_000, OTHER, "bob", UserModes::default()),
    );
    let alice = |wall: u64, payload: Payload| ev(1, wall, Some(ALICE), payload);
    apply(
        &mut s,
        &alice(
            5_000_000,
            Payload::ChannelJoin {
                session: ALICE,
                channel: "#old".into(),
                key: None,
            },
        ),
    );
    apply(
        &mut s,
        &ev(
            1,
            5_000_001,
            Some(OTHER),
            Payload::ChannelJoin {
                session: OTHER,
                channel: "#old".into(),
                key: None,
            },
        ),
    );
    apply(
        &mut s,
        &alice(
            5_000_002,
            Payload::ChannelMode {
                session: ALICE,
                channel: "#old".into(),
                changes: vec![
                    ModeChange::Flag {
                        flag: ChanFlag::Moderated,
                        on: true,
                    },
                    ModeChange::Voice {
                        target: OTHER,
                        on: true,
                    },
                    ModeChange::Ban {
                        mask: "*!*@spam.example".into(),
                        on: true,
                    },
                ],
            },
        ),
    );
    apply(
        &mut s,
        &alice(
            5_000_003,
            Payload::ChannelTopic {
                session: ALICE,
                channel: "#old".into(),
                text: "old topic".into(),
            },
        ),
    );
    let chan = &s.channels["#old"];
    assert_eq!(chan.created.wall_ms / 1000, 5000);
    assert!(chan.modes.moderated && chan.members[&ALICE].op && chan.members[&OTHER].voice);
    assert_eq!(chan.bans.len(), 1);
    assert!(chan.topic.is_some());
    s
}

fn burst_join(
    wall: u64,
    by: Option<SessionId>,
    channel: &str,
    ts: Option<u64>,
    modes: ChannelModes,
    op: bool,
) -> Event {
    ev(
        SVC,
        wall,
        None,
        Payload::ServiceAct {
            act: ServiceAct::BurstJoin {
                channel: channel.into(),
                ts,
                modes,
                op,
                voice: false,
            },
            by,
        },
    )
}

fn secret() -> ChannelModes {
    ChannelModes {
        secret: true,
        ..ChannelModes::default()
    }
}

/// `channel.burst`, a channel the network does not have: created at the given TS (none: the event's time) with the
/// pseudo-user opped (or not) and exactly the given modes, as an ircu2 `BURST` of a new channel (`m_burst.c`).
#[test]
fn burst_join_creates_a_missing_channel() {
    let s = burst_world(&[Scope::ChannelBurst]);
    let e = burst_join(6_000_000, Some(XUSER), "#fresh", Some(4000), secret(), true);
    assert_eq!(refused(&s, &e), None);
    let mut t = s.clone();
    apply(&mut t, &e);
    let chan = &t.channels["#fresh"];
    assert_eq!(chan.created.wall_ms, 4_000_000);
    assert_eq!(chan.modes, secret());
    assert_eq!(chan.members.len(), 1);
    assert!(chan.members[&XUSER].op && !chan.members[&XUSER].delayed);
    assert!(t.users[&XUSER].channels.contains("#fresh"));

    let mut t = s.clone();
    let e = burst_join(
        6_000_000,
        Some(XUSER),
        "#fresh",
        None,
        ChannelModes::default(),
        false,
    );
    apply(&mut t, &e);
    let chan = &t.channels["#fresh"];
    assert_eq!(chan.created.wall_ms, 6_000_000, "the event's time");
    assert!(!chan.members[&XUSER].op);
    // A name that is no channel name creates nothing.
    let mut t = s.clone();
    apply(
        &mut t,
        &burst_join(6_000_000, Some(XUSER), "nochan", None, secret(), true),
    );
    assert_eq!(t.channels, s.channels);
}

/// An existing channel and no TS, the channel's or a newer one: the pseudo-user joins with the requested status,
/// the network's TS is kept (GNUWorld `xServer::JoinChannel` bursts the channel's TS, `server.cc` 1452-1458) and the
/// modes are added as an equal-TS `BURST` adds them (`m_burst.c` 361-365); nobody else's status changes.
#[test]
fn burst_join_of_an_existing_channel_keeps_its_ts() {
    let s = burst_world(&[Scope::ChannelBurst]);
    for ts in [None, Some(0), Some(5000), Some(9000)] {
        let e = burst_join(6_000_000, Some(XUSER), "#old", ts, secret(), true);
        assert_eq!(refused(&s, &e), None, "{ts:?}");
        let mut t = s.clone();
        apply(&mut t, &e);
        let chan = &t.channels["#old"];
        assert_eq!(chan.created, s.channels["#old"].created, "{ts:?}");
        assert!(chan.members[&XUSER].op, "{ts:?}");
        assert!(chan.members[&ALICE].op && chan.members[&OTHER].voice);
        assert!(chan.modes.moderated && chan.modes.secret);
        assert_eq!(chan.bans.len(), 1);
        assert!(chan.topic.is_some());
        assert!(t.users[&XUSER].channels.contains("#old"));
    }
    // Already a member: the status is added, as for a member a `BURST` lists again.
    let mut t = s.clone();
    let plain = |wall: u64, op: bool| {
        burst_join(wall, Some(XUSER), "#old", None, ChannelModes::default(), op)
    };
    apply(&mut t, &plain(6_000_000, false));
    assert!(!t.channels["#old"].members[&XUSER].op);
    apply(&mut t, &plain(6_000_001, true));
    assert!(t.channels["#old"].members[&XUSER].op);
}

/// An older TS (`channel.burst.ts`): as an older ircu2 `BURST` (`m_burst.c` 281-360) and GNUWorld's
/// `removeAllChanModes`, the network's modes, bans, topic and every member's op and voice go, the channel takes the
/// older TS, and the pseudo-user is opped with the given modes. Without the scope it is refused and changes nothing.
#[test]
fn burst_join_with_an_older_ts_wipes_the_channel() {
    let s = burst_world(&[Scope::ChannelBurst, Scope::ChannelBurstTs]);
    let e = burst_join(6_000_000, Some(XUSER), "#old", Some(4000), secret(), true);
    assert_eq!(refused(&s, &e), None);
    let mut t = s.clone();
    apply(&mut t, &e);
    let chan = &t.channels["#old"];
    assert_eq!(chan.created.wall_ms, 4_000_000);
    assert_eq!(chan.modes, secret());
    assert!(chan.bans.is_empty() && chan.topic.is_none());
    assert!(chan.members[&XUSER].op);
    assert!(!chan.members[&ALICE].op && !chan.members[&OTHER].voice);
    assert_eq!(chan.members.len(), 3);
    // The same events give the same state on another node.
    let mut u = s.clone();
    apply(&mut u, &e);
    assert_eq!(u, t);

    let weak = burst_world(&[Scope::ChannelBurst]);
    assert_eq!(
        refused(&weak, &e),
        Some(Refusal::Scope(Scope::ChannelBurstTs))
    );
    let mut t = weak.clone();
    apply(&mut t, &e);
    assert_eq!(t.channels, weak.channels);
    // The scope is not needed for a TS that is not older.
    let same = burst_join(6_000_000, Some(XUSER), "#old", Some(5000), secret(), true);
    assert_eq!(refused(&weak, &same), None);
}

/// An older TS with net-ride modes (`m_burst.c` 281-321, `netride_modes` 110-140): the mesh's members the modes would
/// not have let in are kicked as Net Riders (`+i`: all but operators; `+k` with another key: all), as an ircu2 server
/// kicks its own; the P10 side's members are left to their own servers (they kick them when the `BURST` reaches them),
/// and the joining pseudo-user is never one. Invites go (`mode_invite_clear`).
#[test]
fn burst_join_with_an_older_ts_kicks_net_riders() {
    const CAROL: SessionId = SessionId(0x62);
    const DAVE: SessionId = SessionId(0x63);
    let mut s = burst_world(&[Scope::ChannelBurst, Scope::ChannelBurstTs]);
    for (sid, nick, wall) in [(CAROL, "carol", 5_000_010), (DAVE, "dave", 5_000_012)] {
        apply(&mut s, &introduce(1, wall, sid, nick, UserModes::default()));
        apply(
            &mut s,
            &ev(
                1,
                wall + 1,
                Some(sid),
                Payload::ChannelJoin {
                    session: sid,
                    channel: "#old".into(),
                    key: None,
                },
            ),
        );
    }
    s.users.get_mut(&CAROL).expect("carol").oper = Some(oper::OperGrant::Service {
        class: "admin".into(),
        scope: None,
    });
    // Dave is a P10 user.
    s.p10.users.insert(
        DAVE,
        ircu3_core::p10::ForeignUser {
            server: ircu3_core::p10::ServerNumeric(1),
            numeric: ircu3_core::p10::ClientNumeric(1),
        },
    );
    apply(
        &mut s,
        &burst_join(
            5_000_020,
            Some(XUSER),
            "#old",
            None,
            ChannelModes::default(),
            false,
        ),
    );
    s.channels
        .get_mut("#old")
        .expect("#old")
        .invites
        .insert(YUSER);
    assert!(s.channels["#old"].members.contains_key(&XUSER));

    let invite_only = ChannelModes {
        invite_only: true,
        ..ChannelModes::default()
    };
    let keyed = ChannelModes {
        key: Some("sekrit".into()),
        ..ChannelModes::default()
    };
    for (modes, riders) in [
        (invite_only, vec![ALICE, OTHER]),
        (keyed, vec![ALICE, OTHER, CAROL]),
    ] {
        let e = burst_join(
            6_000_000,
            Some(XUSER),
            "#old",
            Some(4000),
            modes.clone(),
            true,
        );
        assert_eq!(refused(&s, &e), None);
        let mut t = s.clone();
        apply(&mut t, &e);
        let chan = &t.channels["#old"];
        assert_eq!(chan.created.wall_ms, 4_000_000);
        assert_eq!(chan.modes, modes);
        let left: Vec<SessionId> = [ALICE, OTHER, CAROL, DAVE, XUSER]
            .into_iter()
            .filter(|sid| !chan.members.contains_key(sid))
            .collect();
        assert_eq!(left, riders, "{modes:?}");
        for sid in [ALICE, OTHER, CAROL, DAVE, XUSER] {
            assert_eq!(
                t.users[&sid].channels.contains("#old"),
                chan.members.contains_key(&sid),
                "{sid:?} {modes:?}"
            );
        }
        assert!(chan.members[&XUSER].op && !chan.members[&DAVE].op);
        assert!(chan.invites.is_empty(), "invites cleared");
        let mut u = s.clone();
        apply(&mut u, &e);
        assert_eq!(u, t, "the same on another node");
    }
    // The channel's own key does not ride.
    s.channels.get_mut("#old").expect("#old").modes.key = Some("sekrit".into());
    let e = burst_join(
        6_000_000,
        Some(XUSER),
        "#old",
        Some(4000),
        ChannelModes {
            key: Some("sekrit".into()),
            ..ChannelModes::default()
        },
        true,
    );
    let mut t = s.clone();
    apply(&mut t, &e);
    assert_eq!(t.channels["#old"].members.len(), 5);
}

/// The refusals, at submit (`service::refusal`) and at apply alike: no `channel.burst`, no pseudo-user (`by`), not
/// its own pseudo-user, `+R` without `channel.register`.
#[test]
fn burst_join_refusals() {
    let s = burst_world(&[]);
    let cases = vec![
        (
            burst_join(6_000_000, Some(XUSER), "#old", None, secret(), true),
            Refusal::Scope(Scope::ChannelBurst),
        ),
        (
            burst_join(6_000_000, Some(XUSER), "#fresh", None, secret(), true),
            Refusal::Scope(Scope::ChannelBurst),
        ),
    ];
    let granted = burst_world(&[Scope::ChannelBurst]);
    let registered = ChannelModes {
        registered: true,
        ..ChannelModes::default()
    };
    let granted_cases = vec![
        (
            burst_join(6_000_000, None, "#old", None, secret(), true),
            Refusal::Malformed,
        ),
        (
            burst_join(6_000_000, Some(YUSER), "#old", None, secret(), true),
            Refusal::NotOwn,
        ),
        (
            burst_join(6_000_000, Some(ALICE), "#old", None, secret(), true),
            Refusal::NotOwn,
        ),
        (
            burst_join(6_000_000, Some(XUSER), "#old", None, registered, true),
            Refusal::Scope(Scope::ChannelRegister),
        ),
    ];
    for (state, cases) in [(&s, &cases), (&granted, &granted_cases)] {
        for (e, why) in cases {
            assert_eq!(refused(state, e).as_ref(), Some(why), "{e:?}");
            let mut t = state.clone();
            apply(&mut t, e);
            assert_eq!(t.channels, state.channels, "{e:?}");
            assert_eq!(t.users, state.users, "{e:?}");
        }
    }
}

/// The scopes' names and bits: `channel.burst` is bit 21, `channel.burst.ts` bit 22 (append-only).
#[test]
fn burst_scopes_names_and_bits() {
    assert_eq!(Scope::from_name("channel.burst"), Some(Scope::ChannelBurst));
    assert_eq!(
        Scope::from_name("channel.burst.ts"),
        Some(Scope::ChannelBurstTs)
    );
    let bits = |scope: Scope| {
        let bytes = encoding::encode(&service::Scopes::of(&[scope]));
        encoding::decode::<u64>(&bytes).expect("u64")
    };
    assert_eq!(bits(Scope::ChannelBurst), 1 << 21);
    assert_eq!(bits(Scope::ChannelBurstTs), 1 << 22);
}

/// `query.xquery` (a service's `XQUERY` to another server) is bit 23 (append-only).
#[test]
fn xquery_scope_name_and_bit() {
    assert_eq!(Scope::from_name("query.xquery"), Some(Scope::QueryXquery));
    let bytes = encoding::encode(&service::Scopes::of(&[Scope::QueryXquery]));
    assert_eq!(encoding::decode::<u64>(&bytes).expect("u64"), 1 << 23);
}

/// `account.lookup` (an account's id from the policy backend) is bit 24 (append-only).
#[test]
fn account_lookup_scope_name_and_bit() {
    assert_eq!(
        Scope::from_name("account.lookup"),
        Some(Scope::AccountLookup)
    );
    let bytes = encoding::encode(&service::Scopes::of(&[Scope::AccountLookup]));
    assert_eq!(encoding::decode::<u64>(&bytes).expect("u64"), 1 << 24);
}

/// `channel.ts` (a `MODE` with the channel timestamp) is bit 25 and `user.tls.fingerprint` bit 26 (append-only); bit
/// 27 is unknown.
#[test]
fn channel_ts_and_fingerprint_scope_names_and_bits() {
    assert_eq!(Scope::from_name("channel.ts"), Some(Scope::ChannelTs));
    assert_eq!(
        Scope::from_name("user.tls.fingerprint"),
        Some(Scope::UserTlsFingerprint)
    );
    let bits = |s: Scope| {
        encoding::decode::<u64>(&encoding::encode(&service::Scopes::of(&[s]))).expect("u64")
    };
    assert_eq!(bits(Scope::ChannelTs), 1 << 25);
    assert_eq!(bits(Scope::UserTlsFingerprint), 1 << 26);
    let all = encoding::encode(&((1u64 << 27) - 1));
    assert!(encoding::decode::<service::Scopes>(&all).is_ok());
    let unknown = encoding::encode(&(1u64 << 27));
    assert!(encoding::decode::<service::Scopes>(&unknown).is_err());
}

/// `burst_world` with `scopes` added at rules version `version` (`ActivateRules`), and `#ms`, which alice created at
/// 5000.7 s, so its TS in whole seconds is 5000.
fn mode_ts_world(scopes: &[Scope], version: u16) -> State {
    let mut s = burst_world(scopes);
    apply(
        &mut s,
        &ev(
            1,
            5_000_700,
            Some(ALICE),
            Payload::ChannelJoin {
                session: ALICE,
                channel: "#ms".into(),
                key: None,
            },
        ),
    );
    apply(
        &mut s,
        &ev(1, 5_500_000, None, Payload::ActivateRules { version }),
    );
    assert_eq!(s.rules_version, version);
    s
}

fn registered(on: bool) -> Vec<ModeChange> {
    vec![ModeChange::Flag {
        flag: ChanFlag::Registered,
        on,
    }]
}

/// A service `MODE` (`OpMode` with `opmode`) of `channel` with `ts`, from its server or pseudo-user `by`.
fn mode_ts(
    wall: u64,
    by: Option<SessionId>,
    opmode: bool,
    channel: &str,
    ts: Option<u64>,
) -> Event {
    let (channel, changes) = (channel.to_string(), registered(true));
    let act = match (opmode, ts) {
        (true, Some(ts)) => ServiceAct::OpModeTs {
            channel,
            changes,
            ts,
        },
        (false, Some(ts)) => ServiceAct::ModeTs {
            channel,
            changes,
            ts,
        },
        (true, None) => ServiceAct::OpMode { channel, changes },
        (false, None) => ServiceAct::Mode { channel, changes },
    };
    ev(SVC, wall, None, Payload::ServiceAct { act, by })
}

/// GNUWorld's `Mode(chan, "+R", channelTS)` without joining: an older TS becomes the channel's (in seconds, as a P10
/// server's `MODE` TS, `channel.c` 3525-3526) and the mode applies; nothing is wiped: the modes, ban, topic, op and
/// voice stay.
#[test]
fn service_mode_with_an_older_ts_takes_it_without_a_wipe() {
    let s = mode_ts_world(&[Scope::ChannelRegister, Scope::ChannelTs], 2);
    let e = mode_ts(6_000_000, None, false, "#old", Some(4000));
    assert_eq!(refused(&s, &e), None);
    let mut t = s.clone();
    apply(&mut t, &e);
    let chan = &t.channels["#old"];
    assert_eq!(chan.created.wall_ms, 4_000_000);
    assert!(chan.modes.registered && chan.modes.moderated);
    assert!(chan.members[&ALICE].op && chan.members[&OTHER].voice);
    assert_eq!(chan.bans.len(), 1);
    assert!(chan.topic.is_some());
    let mut u = s.clone();
    apply(&mut u, &e);
    assert_eq!(u, t, "every node alike");
}

/// An equal TS, compared in whole seconds (`strict::ts_of`): the mode applies and the channel keeps its own stamp. A
/// newer one is refused (ircu2 bounces it, `channel.c` 3527-3550) and changes nothing.
#[test]
fn service_mode_ts_equal_in_seconds_applies_and_newer_is_refused() {
    let s = mode_ts_world(&[Scope::ChannelRegister, Scope::ChannelTs], 2);
    let created = s.channels["#ms"].created;
    let equal = mode_ts(6_000_000, None, false, "#ms", Some(5000));
    assert_eq!(refused(&s, &equal), None);
    let mut t = s.clone();
    apply(&mut t, &equal);
    assert!(t.channels["#ms"].modes.registered);
    assert_eq!(t.channels["#ms"].created, created);

    for newer in [
        mode_ts(6_000_000, None, false, "#ms", Some(5001)),
        mode_ts(6_000_000, None, false, "#old", Some(5001)),
        mode_ts(6_000_000, Some(XUSER), false, "#old", Some(9000)),
    ] {
        assert_eq!(refused(&s, &newer), Some(Refusal::NewerTs));
        let mut t = s.clone();
        apply(&mut t, &newer);
        assert_eq!(t.channels, s.channels);
    }
}

/// `OPMODE` with a TS, and a pseudo-user's `MODE` with one (shown as the pseudo-user's): the older TS is taken as for
/// the server's `MODE`.
#[test]
fn service_opmode_and_pseudo_user_mode_take_an_older_ts() {
    let s = mode_ts_world(
        &[
            Scope::ChannelRegister,
            Scope::ChannelTs,
            Scope::ChannelOpmode,
        ],
        2,
    );
    for e in [
        mode_ts(6_000_000, None, true, "#old", Some(4000)),
        mode_ts(6_000_000, Some(XUSER), false, "#old", Some(4000)),
    ] {
        assert_eq!(refused(&s, &e), None);
        let mut t = s.clone();
        apply(&mut t, &e);
        let chan = &t.channels["#old"];
        assert_eq!(chan.created.wall_ms, 4_000_000, "{e:?}");
        assert!(chan.modes.registered && chan.members[&ALICE].op);
    }
}

/// A TS needs `channel.ts` and rules 2 (`ModeTs`); on rules 1 the act is refused and changes nothing, while a
/// `Mode` applies as before; a `ModeTs` with 0 (ircu2's "no TS") needs no `channel.ts`.
#[test]
fn service_mode_ts_needs_the_scope_and_rules_2() {
    let e = mode_ts(6_000_000, None, false, "#old", Some(4000));
    let unscoped = mode_ts_world(&[Scope::ChannelRegister], 2);
    assert_eq!(
        refused(&unscoped, &e),
        Some(Refusal::Scope(Scope::ChannelTs))
    );
    let mut t = unscoped.clone();
    apply(&mut t, &e);
    assert_eq!(t.channels, unscoped.channels);

    let rules1 = mode_ts_world(&[Scope::ChannelRegister, Scope::ChannelTs], 1);
    assert_eq!(refused(&rules1, &e), Some(Refusal::Rules(2)));
    let mut t = rules1.clone();
    apply(&mut t, &e);
    assert_eq!(t.channels, rules1.channels);
    // `ModeTs` with 0 (no timestamp) is refused on rules 1 too: no build below rules 2 ever applies the act.
    let zero = mode_ts(6_000_000, None, false, "#old", Some(0));
    assert_eq!(refused(&rules1, &zero), Some(Refusal::Rules(2)));
    let plain = mode_ts(6_000_000, None, false, "#old", None);
    for (s, e) in [(&rules1, &plain), (&unscoped, &plain), (&unscoped, &zero)] {
        assert_eq!(refused(s, e), None);
        let mut t = s.clone();
        apply(&mut t, e);
        assert!(t.channels["#old"].modes.registered);
        assert_eq!(t.channels["#old"].created, s.channels["#old"].created);
    }
}

fn silence_of(server: u32, wall: u64, session: SessionId, masks: &[String], on: bool) -> Event {
    use ircu3_core::event::SilenceChange;
    ev(
        server,
        wall,
        Some(session),
        Payload::UserSilence {
            session,
            changes: masks
                .iter()
                .map(|mask| SilenceChange {
                    mask: mask.clone(),
                    on,
                })
                .collect(),
        },
    )
}

/// A service pseudo-user's SILENCE list has no entry or byte cap from `SERVICE_SILENCE_UNCAPPED_RULES`: ircu2's
/// `forward_silences` checks the limits only for its own users (`m_silence.c` 128-170), so a services server's users
/// have none. Below it, and for every other user at any rules version, the limits hold.
#[test]
fn pseudo_user_silence_is_uncapped_from_rules_3() {
    use ircu3_core::rules;
    use ircu3_core::silence::MAX_SILENCE_LENGTH;
    assert_eq!(rules::SERVICE_SILENCE_UNCAPPED_RULES, 3);
    assert!(!rules::service_silence_uncapped(2) && rules::service_silence_uncapped(3));
    let many = rules::MAX_SILENCE + 15;
    let masks: Vec<String> = (0..many).map(|i| format!("*!*@flood{i}.example")).collect();
    let after = |version: u16, server: u32, session: SessionId| {
        let mut s = base();
        apply(&mut s, &ev(1, 10, None, Payload::ActivateRules { version }));
        assert_eq!(s.rules_version, version);
        let e = silence_of(server, 20, session, &masks, true);
        assert_eq!(refused(&s, &e), None);
        apply(&mut s, &e);
        s
    };
    // Rules 2: X is capped as any user.
    assert_eq!(
        after(2, SVC, XUSER).users[&XUSER].silence.len(),
        rules::MAX_SILENCE
    );
    // Rules 3: X holds every entry; alice (a node's user) is still capped.
    assert_eq!(after(3, SVC, XUSER).users[&XUSER].silence, masks);
    assert_eq!(
        after(3, 1, ALICE).users[&ALICE].silence.len(),
        rules::MAX_SILENCE
    );

    // Nor is X's list held to the byte budget; apply_ban still drops covered entries, and removals apply.
    let long: Vec<String> = (0..rules::MAX_SILENCE * 3)
        .map(|i| format!("*!*@{}{i}.example", "h".repeat(60)))
        .collect();
    let mut s = after(3, SVC, XUSER);
    apply(&mut s, &silence_of(SVC, 21, XUSER, &long, true));
    let list = &s.users[&XUSER].silence;
    assert_eq!(list.len(), many + long.len());
    assert!(list.iter().map(String::len).sum::<usize>() > MAX_SILENCE_LENGTH);
    apply(
        &mut s,
        &silence_of(SVC, 22, XUSER, &["*!*@flood*".into()], true),
    );
    assert_eq!(
        s.users[&XUSER].silence.len(),
        long.len() + 1,
        "covered entries go"
    );
    apply(
        &mut s,
        &silence_of(SVC, 23, XUSER, &["*!*@*".into()], false),
    );
    assert!(s.users[&XUSER].silence.is_empty());
}
