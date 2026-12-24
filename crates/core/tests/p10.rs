//! p10-border.md: the P10 border in apply. `Payload::P10Ops` from the configured border, the
//! strict IRCu TS rules of the P10 ops (ircu2 `m_burst.c`, `m_create.c`, `m_join.c`, `m_mode.c`/`channel.c`,
//! `m_topic.c`, `m_nick.c`), their authority (uworld, P10 operators through the configured class), and the hooks
//! that remove the P10 side as a P10 SQUIT would: `Partition`, `ServerRestarted`, `NetworkConfig`, `Merge`.
//!
//! Expected values are written out by hand from the ircu2 sources cited per test; they are never derived from the
//! code under test.

use std::collections::BTreeMap;

use ircu3_core::apply::apply;
use ircu3_core::event::{ChanFlag, Event, ModeChange, Payload, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::merge::{KillReason, SideState, merge_sides, merge_sides_at};
use ircu3_core::netconfig::{NetConfig, NetLink, NetMember, NetRole};
use ircu3_core::numnick::{Numnick, NumnickHome, first_candidate};
use ircu3_core::oper::OperGrant;
use ircu3_core::p10::strict::{self, BurstChannel, RiderTraits};
use ircu3_core::p10::{
    BurstMember, ClientNumeric, P10Config, P10Op, P10Source, ServerFlags, ServerNumeric, UserOpMode,
};
use ircu3_core::rules;
use ircu3_core::sline::{SlineConfig, SlineTypes};
use ircu3_core::state::{AccountMeta, ChannelModes, State, UserModes};
use proptest::prelude::*;

// ---- Fixtures ----

/// The gateway member that hosts the border (`s1`), our P10 numeric and name.
const BORDER: u32 = 1;
const OURS: ServerNumeric = ServerNumeric(9);
/// The border's direct P10 peer (a hub) and a leaf behind it.
const HUB: ServerNumeric = ServerNumeric(1);
const LEAF: ServerNumeric = ServerNumeric(2);

/// Mesh users (on member 2) and P10 users.
const MESH: SessionId = SessionId(0x10);
const MESH2: SessionId = SessionId(0x11);
const P1: SessionId = SessionId(0xf1);
const P2: SessionId = SessionId(0xf2);

/// Wall clock of the fixtures, in seconds (P10 TS) and milliseconds.
const T: u64 = 1_800_000_000;

fn origin(server: u32, inc: u64) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(inc),
    }
}

fn stamp_at(server: u32, inc: u64, wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(server),
        incarnation: Incarnation(inc),
    }
}

fn p10_config() -> P10Config {
    P10Config {
        name: "mesh.example.net".into(),
        numeric: OURS,
        description: "the mesh".into(),
        gateway: "s1".into(),
        oper_class: "oper".into(),
        uworld: vec!["uworld.example.net".into()],
        servers: Vec::new(),
        uplinks: vec!["hub.example.net".into()],
        network_features: false,
        network_time: false,
    }
}

/// Member `id`: `s1` is the gateway (zero votes), the others hubs.
fn net_member(id: u32) -> NetMember {
    let gateway = id == BORDER;
    NetMember {
        id: ServerId(id),
        name: format!("s{id}"),
        role: if gateway {
            NetRole::Gateway
        } else {
            NetRole::Hub
        },
        votes: u16::from(!gateway),
        address: None,
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        client_address: None,
    }
}

fn network(p10: Option<P10Config>) -> NetConfig {
    let p10 = p10.map(Box::new);
    NetConfig {
        version: 1,
        name: "net".into(),
        admin_key: [0; 32],
        members: (1..=3).map(net_member).collect(),
        links: vec![NetLink {
            a: "s1".into(),
            b: "s2".into(),
        }],
        features: Default::default(),
        limits: Default::default(),
        quorum: Default::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: ircu3_core::oper::default_oper_classes(),
        p10,
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    }
}

fn bordered() -> State {
    State {
        network: Some(network(Some(p10_config()))),
        ..State::new()
    }
}

/// A batch of P10 ops from `server` (incarnation `inc`) at `wall_ms`.
fn ops_from(server: u32, inc: u64, wall_ms: u64, ops: Vec<P10Op>) -> Event {
    Event {
        origin: origin(server, inc),
        seq: wall_ms,
        stamp: stamp_at(server, inc, wall_ms),
        session: None,
        payload: Payload::P10Ops { ops },
    }
}

/// A batch from the border at `T` seconds plus `dt` milliseconds.
fn ops(dt: u64, ops: Vec<P10Op>) -> Event {
    ops_from(BORDER, 1, T * 1000 + dt, ops)
}

fn server_op(numeric: ServerNumeric, name: &str, uplink: ServerNumeric) -> P10Op {
    P10Op::Server {
        numeric,
        name: name.into(),
        uplink,
        hops: 1,
        start_ts: T - 100,
        link_ts: T,
        protocol: 10,
        bursting: true,
        flags: ServerFlags {
            hub: true,
            ..ServerFlags::default()
        },
        description: "a server".into(),
    }
}

fn link() -> Vec<P10Op> {
    vec![
        server_op(HUB, "hub.example.net", OURS),
        server_op(LEAF, "leaf.example.net", HUB),
    ]
}

fn nick_op(
    session: SessionId,
    server: ServerNumeric,
    n: u32,
    nick: &str,
    ts: u64,
    ip: &str,
) -> P10Op {
    P10Op::Nick {
        session,
        server,
        numeric: ClientNumeric(n),
        nick: nick.into(),
        ts,
        ident: "user".into(),
        host: format!("{nick}.example.org"),
        ip: ip.into(),
        realname: "P10 user".into(),
        invisible: false,
        oper: false,
        umodes: UserModes::default(),
        account: None,
        account_meta: AccountMeta::default(),
    }
}

/// A mesh user on member 2 with the nick TS `ts` (seconds), user `user` and IP `ip`.
fn mesh_user(sid: SessionId, nick: &str, ts: u64, user: &str, ip: &str) -> Event {
    Event {
        origin: origin(2, 1),
        seq: ts,
        stamp: stamp_at(2, 1, ts * 1000 + 123),
        session: Some((sid, Generation(0))),
        payload: Payload::UserIntroduce {
            account_id: 0,
            account_flags: 0,
            session: sid,
            nick: nick.into(),
            ident: user.into(),
            host: format!("{nick}.mesh.example"),
            ip: ip.into(),
            realname: "mesh user".into(),
            account: None,
            umodes: UserModes::default(),
            tls: false,
            invisible: false,
        },
    }
}

fn mesh_event(sid: SessionId, wall_ms: u64, payload: Payload) -> Event {
    Event {
        origin: origin(2, 1),
        seq: wall_ms,
        stamp: stamp_at(2, 1, wall_ms),
        session: Some((sid, Generation(0))),
        payload,
    }
}

fn mesh_join(sid: SessionId, wall_ms: u64, channel: &str) -> Event {
    mesh_event(
        sid,
        wall_ms,
        Payload::ChannelJoin {
            session: sid,
            channel: channel.into(),
            key: None,
        },
    )
}

fn mesh_mode(sid: SessionId, wall_ms: u64, channel: &str, changes: Vec<ModeChange>) -> Event {
    mesh_event(
        sid,
        wall_ms,
        Payload::ChannelMode {
            session: sid,
            channel: channel.into(),
            changes,
        },
    )
}

fn run(mut s: State, events: &[Event]) -> State {
    for e in events {
        apply(&mut s, e);
        assert_eq!(s.p10_invariants(), Ok(()), "after {e:?}");
        if let Some(n) = netsplit_after(&s, e) {
            apply(&mut s, &n);
            assert_eq!(s.p10_invariants(), Ok(()), "after {n:?}");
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

/// The border linked: our hub and leaf, P1 (on the hub) and P2 (on the leaf).
fn linked() -> State {
    run(
        bordered(),
        &[ops(
            0,
            [
                link(),
                vec![
                    nick_op(P1, HUB, 1, "pone", T - 50, "10.0.0.1"),
                    nick_op(P2, LEAF, 1, "ptwo", T - 40, "10.0.0.2"),
                ],
            ]
            .concat(),
        )],
    )
}

fn chan_ts(s: &State, name: &str) -> u64 {
    strict::ts_of(s.channels[&rules::casefold_rfc1459(name)].created)
}

fn member(s: &State, name: &str, sid: SessionId) -> Option<(bool, bool)> {
    s.channels
        .get(&rules::casefold_rfc1459(name))
        .and_then(|c| c.members.get(&sid))
        .map(|m| (m.op, m.voice))
}

// ---- Gates ----

/// With no `p10` table, or from any member but the border, `P10Ops` changes nothing.
#[test]
fn p10_ops_apply_only_from_the_configured_border() {
    let batch = ops(0, link());
    let unconfigured = State {
        network: Some(network(None)),
        ..bordered()
    };
    assert_eq!(
        run(unconfigured.clone(), std::slice::from_ref(&batch)),
        unconfigured
    );
    let other = ops_from(2, 1, T * 1000, link());
    assert_eq!(run(bordered(), &[other]), bordered());
    let s = run(bordered(), &[batch]);
    assert_eq!(s.p10.owner, Some(origin(BORDER, 1)));
    assert_eq!(s.p10.servers.len(), 2);
    assert_eq!(s.p10.servers[&LEAF].uplink, HUB);
}

/// A newer incarnation of the border links anew: what the old one introduced goes first (its link is gone). A late
/// batch of the old incarnation changes nothing.
#[test]
fn a_new_border_incarnation_starts_a_new_p10_side() {
    let s = linked();
    assert_eq!(s.users.len(), 2);
    let late = ops_from(
        BORDER,
        1,
        T * 1000 + 5,
        vec![nick_op(SessionId(0xf3), HUB, 3, "late", T, "")],
    );
    let fresh = ops_from(
        BORDER,
        2,
        T * 1000 + 10,
        vec![server_op(HUB, "hub.example.net", OURS)],
    );
    let s = run(s, &[fresh]);
    assert_eq!(s.p10.owner, Some(origin(BORDER, 2)));
    assert!(s.users.is_empty());
    assert_eq!(s.p10.servers.len(), 1);
    let s2 = run(s.clone(), &[late]);
    assert_eq!(s2, s);
}

/// `SERVER` (ircu2 `m_server.c` `ms_server`, P11.md §4.4/§4.7): refused for our numeric or name, a member's name,
/// a known numeric or name, an unknown uplink, a second direct peer (one link), a name outside the configured masks,
/// and a juped name.
#[test]
fn server_introductions_are_checked() {
    let s = linked();
    let refused = [
        server_op(OURS, "x.example.net", HUB),
        server_op(ServerNumeric(5), "mesh.example.net", HUB),
        server_op(LEAF, "other.example.net", HUB),
        server_op(ServerNumeric(5), "LEAF.example.net", HUB),
        server_op(ServerNumeric(5), "x.example.net", ServerNumeric(77)),
        server_op(ServerNumeric(5), "x.example.net", OURS),
        server_op(ServerNumeric(4096), "x.example.net", HUB),
        server_op(ServerNumeric(5), "nodot", HUB),
        // The mesh's own P10 servers: s2's (9 + 2), the Hydra server's (9 + 1023) and its name.
        server_op(ServerNumeric(11), "x.example.net", HUB),
        server_op(ServerNumeric(1032), "x.example.net", HUB),
        server_op(ServerNumeric(5), "HYDRA.mesh.example.net", HUB),
    ];
    for op in refused {
        let after = run(s.clone(), &[ops(1, vec![op.clone()])]);
        assert_eq!(after.p10, s.p10, "{op:?}");
    }
    // `s2` is a member's name only with a dot here: use a config member named like a server.
    let mut named = s.clone();
    named.network.as_mut().expect("net").members[1].name = "s2.example".into();
    let after = run(
        named.clone(),
        &[ops(1, vec![server_op(ServerNumeric(5), "S2.EXAMPLE", HUB)])],
    );
    assert_eq!(after.p10, named.p10, "a member's name");
    // A member's client-visible name, `<member>.<network>`: clients would take the P10
    // server for the member.
    for name in ["s2.net", "S3.NET"] {
        let after = run(
            s.clone(),
            &[ops(1, vec![server_op(ServerNumeric(5), name, HUB)])],
        );
        assert_eq!(after.p10, s.p10, "{name}");
    }
    // Masks.
    let mut masked = s.clone();
    masked
        .network
        .as_mut()
        .expect("net")
        .p10
        .as_mut()
        .expect("p10")
        .servers = vec!["*.example.net".into()];
    let after = run(
        masked.clone(),
        &[ops(
            1,
            vec![server_op(ServerNumeric(5), "x.other.org", HUB)],
        )],
    );
    assert_eq!(after.p10, masked.p10);
    let after = run(
        masked,
        &[ops(
            1,
            vec![server_op(ServerNumeric(5), "x.example.net", HUB)],
        )],
    );
    assert!(after.p10.servers.contains_key(&ServerNumeric(5)));
    // An active jupe of the name (`jupe.c`, `m_server.c` "Juped").
    let mut juped = s.clone();
    juped.glines.clear();
    juped.jupes.insert(
        "x.example.net".into(),
        ircu3_core::state::Jupe {
            server: "x.example.net".into(),
            reason: "no".into(),
            expire_ms: T * 1000 + 3_600_000,
            lastmod: Stamp::ZERO,
            active: true,
            set_by: "oper".into(),
        },
    );
    let after = run(
        juped.clone(),
        &[ops(
            1,
            vec![server_op(ServerNumeric(5), "x.example.net", HUB)],
        )],
    );
    assert_eq!(after.p10, juped.p10);
}

/// `SQUIT` (P11.md §6.1): the server, the servers behind it and their users go; of our own numeric, the whole P10
/// side (the link closed). `END_OF_BURST` ends the server's burst.
#[test]
fn squit_removes_the_subtree_and_its_users() {
    let s = linked();
    let s = run(s, &[ops(1, vec![P10Op::EndOfBurst { numeric: LEAF }])]);
    assert!(!s.p10.servers[&LEAF].bursting && s.p10.servers[&HUB].bursting);
    let leaf_gone = run(
        s.clone(),
        &[ops(
            2,
            vec![P10Op::Squit {
                numeric: LEAF,
                reason: "bye".into(),
            }],
        )],
    );
    assert_eq!(leaf_gone.users.keys().copied().collect::<Vec<_>>(), [P1]);
    assert_eq!(
        leaf_gone.p10.servers.keys().copied().collect::<Vec<_>>(),
        [HUB]
    );
    for numeric in [HUB, OURS] {
        let all_gone = run(
            s.clone(),
            &[ops(
                2,
                vec![P10Op::Squit {
                    numeric,
                    reason: "bye".into(),
                }],
            )],
        );
        assert!(
            all_gone.users.is_empty() && all_gone.p10.is_empty(),
            "{numeric:?}"
        );
    }
}

// ---- Users ----

/// `NICK` introduction collisions follow ircu2 `m_nick.c` 446-497 (TS in seconds, user@IP), whoever holds the nick:
/// different user@IP: the younger dies; the same: the older dies; equal TS: both.
#[test]
fn nick_introduction_collisions_follow_ms_nick() {
    // (mesh TS, P10 TS, same user@IP, mesh survives, P10 survives)
    let cases = [
        (T - 10, T - 5, false, true, false),
        (T - 5, T - 10, false, false, true),
        (T - 10, T - 5, true, false, true),
        (T - 5, T - 10, true, true, false),
        (T - 7, T - 7, false, false, false),
        (T - 7, T - 7, true, false, false),
    ];
    for (mesh_ts, p10_ts, same, mesh_lives, p10_lives) in cases {
        let s = run(
            linked(),
            &[
                mesh_user(MESH, "Nick", mesh_ts, "user", "10.1.1.1"),
                ops(
                    5,
                    vec![nick_op(
                        SessionId(0xf5),
                        HUB,
                        5,
                        "NICK",
                        p10_ts,
                        if same { "10.1.1.1" } else { "10.9.9.9" },
                    )],
                ),
            ],
        );
        let case = format!("{mesh_ts} {p10_ts} {same}");
        assert_eq!(s.users.contains_key(&MESH), mesh_lives, "{case}");
        assert_eq!(s.users.contains_key(&SessionId(0xf5)), p10_lives, "{case}");
        assert_eq!(
            s.p10.users.contains_key(&SessionId(0xf5)),
            p10_lives,
            "{case}"
        );
        // Each loser is recorded with IRCu's reason, for the client layer's KILL.
        let reason = if same {
            KillReason::SameUserHost
        } else {
            KillReason::OverruledByOlderNick
        };
        for (sid, lives) in [(MESH, mesh_lives), (SessionId(0xf5), p10_lives)] {
            assert_eq!(s.nick_kills.get(sid), (!lives).then_some(&reason), "{case}");
        }
    }
}

/// A P10 nick change onto a held nick: the same rule, with the changing user as the incoming one (`m_nick.c` 426-433).
#[test]
fn nick_change_collisions_follow_ms_nick() {
    let s = run(
        linked(),
        &[mesh_user(MESH, "target", T - 30, "other", "10.1.1.1")],
    );
    // pone (user "user", 10.0.0.1) changes to "target" with a newer TS: different user@IP, the changer dies.
    let newer = run(
        s.clone(),
        &[ops(
            5,
            vec![P10Op::NickChange {
                session: P1,
                nick: "TARGET".into(),
                ts: T - 20,
            }],
        )],
    );
    assert!(newer.users.contains_key(&MESH) && !newer.users.contains_key(&P1));
    let older = run(
        s.clone(),
        &[ops(
            5,
            vec![P10Op::NickChange {
                session: P1,
                nick: "TARGET".into(),
                ts: T - 40,
            }],
        )],
    );
    assert!(!older.users.contains_key(&MESH));
    assert_eq!(older.users[&P1].nick, "TARGET");
    assert_eq!(older.nicks[&rules::casefold_rfc1459("target")], P1);
    assert_eq!(strict::ts_of(older.users[&P1].nick_ts), T - 40);
    // A change of case only.
    let case = run(
        s,
        &[ops(
            5,
            vec![P10Op::NickChange {
                session: P1,
                nick: "PONE".into(),
                ts: T - 1,
            }],
        )],
    );
    assert_eq!(case.users[&P1].nick, "PONE");
}

/// A P10 user's record: the user and IP as given, modes, `+o` with the configured class, a valid account
/// with its id and flags; the nick TS is the P10 TS in milliseconds; the owner is the border's origin.
/// A numeric already in use is a ghost: its old user goes (P11.md §2.3).
#[test]
fn nick_introduction_builds_the_user() {
    let s = linked();
    let mut op = nick_op(SessionId(0xf7), HUB, 7, "oper", T - 3, "2001:db8::1");
    if let P10Op::Nick {
        oper,
        account,
        account_meta,
        umodes,
        invisible,
        ..
    } = &mut op
    {
        *oper = true;
        *account = Some("acct".into());
        *account_meta = AccountMeta { id: 5, flags: 2 };
        umodes.hidden_host = true;
        *invisible = true;
    }
    let s = run(s, &[ops(5, vec![op])]);
    let u = &s.users[&SessionId(0xf7)];
    assert_eq!(u.owner, origin(BORDER, 1));
    assert_eq!(u.nick_ts.wall_ms, (T - 3) * 1000);
    assert_eq!(u.ip, "2001:db8::1");
    assert!(u.invisible && u.umodes.hidden_host);
    assert_eq!(
        u.oper,
        Some(OperGrant::Service {
            class: "oper".into(),
            scope: None
        })
    );
    assert_eq!(u.account.as_deref(), Some("acct"));
    assert_eq!(u.account_meta, AccountMeta { id: 5, flags: 2 });
    // An account longer than ACCOUNTLEN is not taken (`m_account.c` 164-169).
    let mut long = nick_op(SessionId(0xf8), HUB, 8, "long", T, "");
    if let P10Op::Nick { account, .. } = &mut long {
        *account = Some("x".repeat(13));
    }
    let s = run(s, &[ops(6, vec![long])]);
    assert_eq!(s.users[&SessionId(0xf8)].account, None);
    // The ghost.
    let s = run(
        s,
        &[ops(
            7,
            vec![nick_op(SessionId(0xf9), HUB, 7, "newer", T, "")],
        )],
    );
    assert!(!s.users.contains_key(&SessionId(0xf7)));
    assert_eq!(s.p10.session(HUB, ClientNumeric(7)), Some(SessionId(0xf9)));
    // Refused: an unknown server, a session already used, an invalid nick, an ident or host unusable in a client
    // line (blank, `!`, `@`, control characters, over ircu2's USERLEN 10 / HOSTLEN 63).
    let with = |ident: &str, host: &str| {
        let mut op = nick_op(SessionId(0xfa), HUB, 21, "x", T, "");
        if let P10Op::Nick {
            ident: i, host: h, ..
        } = &mut op
        {
            *i = ident.into();
            *h = host.into();
        }
        op
    };
    let long_host = format!("{}.example", "h".repeat(56));
    for bad in [
        with("a b", "h.example"),
        with("a!b", "h.example"),
        with("a@b", "h.example"),
        with("a\0b", "h.example"),
        with("a\rb", "h.example"),
        with("", "h.example"),
        with("elevenchars", "h.example"),
        with("user", "h st"),
        with("user", "h@st"),
        with("user", "h\nst"),
        with("user", ""),
        with("user", &long_host),
        nick_op(SessionId(0xfa), ServerNumeric(55), 1, "x", T, ""),
        nick_op(MESH, HUB, 20, "x", T, ""),
        nick_op(SessionId(0xfa), HUB, 21, "1digit", T, ""),
        nick_op(SessionId(0xfa), HUB, 21, "sixteen_chars_xx", T, ""),
    ] {
        let s = run(s.clone(), &[mesh_user(MESH, "meshy", T, "u", "")]);
        let after = run(s.clone(), &[ops(8, vec![bad.clone()])]);
        assert_eq!(after, s, "{bad:?}");
    }
}

/// A P10 user's own ops apply only to P10 users: `QUIT`, `AWAY`, `MODE` (`+o` with the configured class, `-o`).
/// A P10 op naming a mesh user as its actor changes nothing.
#[test]
fn p10_user_ops_act_only_for_p10_users() {
    let s = run(
        linked(),
        &[mesh_user(MESH, "meshy", T - 99, "u", "10.1.1.1")],
    );
    let s = run(
        s,
        &[ops(
            5,
            vec![
                P10Op::Away {
                    session: P1,
                    message: Some("gone".into()),
                },
                P10Op::UserMode {
                    session: P1,
                    changes: vec![
                        UserModeChange::Oper {
                            grant: OperGrant::Service {
                                class: "admin".into(),
                                scope: None,
                            },
                        },
                        UserModeChange::Wallops { on: true },
                    ],
                },
                P10Op::Quit {
                    session: P2,
                    reason: "bye".into(),
                },
                P10Op::Quit {
                    session: MESH,
                    reason: "forged".into(),
                },
                P10Op::Away {
                    session: MESH,
                    message: Some("forged".into()),
                },
            ],
        )],
    );
    let p1 = &s.users[&P1];
    assert_eq!(p1.away.as_deref(), Some("gone"));
    assert!(p1.umodes.wallops);
    assert_eq!(
        p1.oper,
        Some(OperGrant::Service {
            class: "oper".into(),
            scope: None
        }),
        "the configured class, not the given one"
    );
    assert!(!s.users.contains_key(&P2) && !s.p10.users.contains_key(&P2));
    assert!(s.users.contains_key(&MESH) && s.users[&MESH].away.is_none());
    let s = run(
        s,
        &[ops(
            6,
            vec![P10Op::UserMode {
                session: P1,
                changes: vec![UserModeChange::Deoper],
            }],
        )],
    );
    assert_eq!(s.users[&P1].oper, None);
}

/// `KILL` (`m_kill.c` `ms_kill`): a P10 user can always be killed from the P10 side. A mesh user only by a uworld
/// server, or by a P10 operator whose class has `KILL`; never by another server or a plain user.
#[test]
fn kill_authority() {
    let mut s = run(
        linked(),
        &[mesh_user(MESH, "meshy", T - 99, "u", "10.1.1.1")],
    );
    s = run(
        s,
        &[ops(
            1,
            vec![server_op(ServerNumeric(3), "uworld.example.net", HUB)],
        )],
    );
    let kill = |by| P10Op::Kill {
        by,
        target: MESH,
        reason: "x".into(),
    };
    for by in [
        P10Source::Server(HUB),
        P10Source::User(P1),
        P10Source::Server(ServerNumeric(55)),
    ] {
        let after = run(s.clone(), &[ops(5, vec![kill(by)])]);
        assert!(after.users.contains_key(&MESH), "{by:?}");
    }
    let after = run(
        s.clone(),
        &[ops(5, vec![kill(P10Source::Server(ServerNumeric(3)))])],
    );
    assert!(!after.users.contains_key(&MESH));
    let oper = run(
        s.clone(),
        &[ops(
            5,
            vec![
                P10Op::UserMode {
                    session: P1,
                    changes: vec![
                        UserModeChange::Deoper,
                        UserModeChange::Oper {
                            grant: OperGrant::Service {
                                class: "oper".into(),
                                scope: None,
                            },
                        },
                    ],
                },
                kill(P10Source::User(P1)),
            ],
        )],
    );
    assert!(!oper.users.contains_key(&MESH));
    // A P10 user killed from the P10 side, by anyone there.
    let after = run(
        s,
        &[ops(
            5,
            vec![P10Op::Kill {
                by: P10Source::User(P1),
                target: P2,
                reason: "x".into(),
            }],
        )],
    );
    assert!(!after.users.contains_key(&P2) && !after.p10.users.contains_key(&P2));
}

/// `ACCOUNT` only from a uworld server (`m_account.c` 127-129), for any user; the account rules of IRCu's account rules.
#[test]
fn account_needs_a_uworld_server() {
    let s = run(
        linked(),
        &[mesh_user(MESH, "meshy", T - 99, "u", "10.1.1.1")],
    );
    let s = run(
        s,
        &[ops(
            1,
            vec![server_op(ServerNumeric(3), "UWORLD.example.net", HUB)],
        )],
    );
    let ac = |by, target| P10Op::Account {
        by,
        target,
        account: "acct".into(),
        id: 7,
        flags: None,
    };
    let after = run(s.clone(), &[ops(5, vec![ac(HUB, MESH), ac(HUB, P1)])]);
    assert_eq!(after, s);
    let after = run(
        s,
        &[ops(
            5,
            vec![ac(ServerNumeric(3), MESH), ac(ServerNumeric(3), P1)],
        )],
    );
    assert_eq!(after.users[&MESH].account.as_deref(), Some("acct"));
    assert_eq!(after.users[&P1].account_meta.id, 7);
}

/// User `OPMODE` (`m_opmode.c` `ms_opmode` 167-222): only from a uworld server, for any user. `+o` grants the
/// configured P10 operator class, `-o` removes the grant, `+x` hides the host of a user with an account
/// (as `hide_hostmask` under `HOST_HIDING`).
#[test]
fn user_opmode_needs_a_uworld_server() {
    let s = run(
        linked(),
        &[mesh_user(MESH, "meshy", T - 99, "u", "10.1.1.1")],
    );
    let s = run(
        s,
        &[ops(
            1,
            vec![server_op(ServerNumeric(3), "UWORLD.example.net", HUB)],
        )],
    );
    let om = |by, target, mode| P10Op::UserOpMode { by, target, mode };
    // From a server that is not uworld: nothing.
    let after = run(
        s.clone(),
        &[ops(
            5,
            vec![
                om(HUB, MESH, UserOpMode::Oper),
                om(HUB, P1, UserOpMode::Oper),
            ],
        )],
    );
    assert_eq!(after, s);
    // From the uworld server: the configured class, network-wide, for a mesh and a P10 user.
    let uw = ServerNumeric(3);
    let after = run(
        s.clone(),
        &[ops(
            5,
            vec![om(uw, MESH, UserOpMode::Oper), om(uw, P1, UserOpMode::Oper)],
        )],
    );
    let class = OperGrant::Service {
        class: "oper".into(),
        scope: None,
    };
    assert_eq!(after.users[&MESH].oper, Some(class.clone()));
    assert_eq!(after.users[&P1].oper, Some(class));
    let after = run(after, &[ops(6, vec![om(uw, MESH, UserOpMode::Deoper)])]);
    assert_eq!(after.users[&MESH].oper, None);
    assert!(after.users[&P1].oper.is_some());
    // `+x` needs an account (`IsAccount(dptr)`).
    let after = run(after, &[ops(7, vec![om(uw, MESH, UserOpMode::HideHost)])]);
    assert!(!after.users[&MESH].umodes.hidden_host);
    let ac = P10Op::Account {
        by: uw,
        target: MESH,
        account: "acct".into(),
        id: 7,
        flags: None,
    };
    let after = run(
        after,
        &[ops(8, vec![ac, om(uw, MESH, UserOpMode::HideHost)])],
    );
    assert!(after.users[&MESH].umodes.hidden_host);
    // An unknown target changes nothing.
    let before = after.clone();
    let after = run(
        after,
        &[ops(9, vec![om(uw, SessionId(0xdead), UserOpMode::Oper)])],
    );
    assert_eq!(after, before);
}

// ---- Channels ----

fn op_on(sid: SessionId) -> ModeChange {
    ModeChange::Op {
        target: sid,
        on: true,
    }
}

/// A mesh channel `#c` created at `created` seconds by MESH (op), with MESH2 joined, `+i` set.
fn mesh_channel(created: u64) -> State {
    run(
        linked(),
        &[
            mesh_user(MESH, "meshy", T - 99, "u", "10.1.1.1"),
            mesh_user(MESH2, "meshy2", T - 98, "u2", "10.1.1.2"),
            mesh_join(MESH, created * 1000 + 1, "#c"),
            mesh_join(MESH2, created * 1000 + 2, "#c"),
            mesh_mode(
                MESH,
                created * 1000 + 3,
                "#c",
                vec![
                    ModeChange::Flag {
                        flag: ChanFlag::Moderated,
                        on: true,
                    },
                    ModeChange::Ban {
                        mask: "*!*@mesh.ban".into(),
                        on: true,
                    },
                ],
            ),
        ],
    )
}

fn burst_op(
    ts: u64,
    modes: ChannelModes,
    members: &[(SessionId, bool, bool)],
    bans: &[&str],
) -> P10Op {
    P10Op::Burst {
        channel: "#C".into(),
        ts,
        modes,
        members: members
            .iter()
            .map(|(session, op, voice)| BurstMember {
                session: *session,
                op: *op,
                voice: *voice,
            })
            .collect(),
        bans: bans.iter().map(|b| (*b).to_owned()).collect(),
    }
}

/// An older `BURST` (`m_burst.c` 281-360): our modes, bans, ops and topic go; `+i` kicks our members but operators
/// (`IsAnOper`, 308-318); the burst's modes, members and bans are taken with its TS.
#[test]
fn older_burst_wipes_the_mesh_side_and_kicks_net_riders() {
    let s = mesh_channel(T - 50);
    let s = run(
        s,
        &[
            Event {
                origin: origin(2, 1),
                seq: 99,
                stamp: stamp_at(2, 1, (T - 49) * 1000),
                session: Some((MESH2, Generation(0))),
                payload: Payload::UserMode {
                    session: MESH2,
                    changes: vec![UserModeChange::Oper {
                        grant: OperGrant::Service {
                            class: "oper".into(),
                            scope: None,
                        },
                    }],
                },
            },
            mesh_event(
                MESH,
                (T - 48) * 1000,
                Payload::ChannelTopic {
                    session: MESH,
                    channel: "#c".into(),
                    text: "mesh topic".into(),
                },
            ),
        ],
    );
    let theirs = ChannelModes {
        invite_only: true,
        ..ChannelModes::default()
    };
    let s = run(
        s,
        &[ops(
            5,
            vec![burst_op(
                T - 100,
                theirs.clone(),
                &[(P1, true, false)],
                &["*!*@p10.ban"],
            )],
        )],
    );
    let c = &s.channels["#c"];
    assert_eq!(strict::ts_of(c.created), T - 100);
    assert_eq!(c.modes, theirs);
    assert_eq!(member(&s, "#c", MESH), None, "kicked as a Net Rider");
    assert_eq!(
        member(&s, "#c", MESH2),
        Some((false, false)),
        "an operator stays, deopped"
    );
    assert_eq!(member(&s, "#c", P1), Some((true, false)));
    assert_eq!(c.bans.keys().cloned().collect::<Vec<_>>(), ["*!*@p10.ban"]);
    assert!(c.topic.is_none());
    assert!(!s.users[&MESH].channels.contains("#c"));
}

/// An older `BURST` whose net ride kicks every mesh member still leaves the channel to the burst's members.
#[test]
fn older_burst_kicking_every_mesh_member_keeps_the_channel() {
    let s = run(
        linked(),
        &[
            mesh_user(MESH, "meshy", T - 99, "u", "10.1.1.1"),
            mesh_join(MESH, (T - 50) * 1000, "#c"),
        ],
    );
    let keyed = ChannelModes {
        key: Some("secret".into()),
        ..ChannelModes::default()
    };
    let s = run(
        s,
        &[ops(
            5,
            vec![burst_op(T - 100, keyed, &[(P1, true, false)], &[])],
        )],
    );
    assert_eq!(
        member(&s, "#c", MESH),
        None,
        "a key mismatch kicks everyone"
    );
    assert_eq!(member(&s, "#c", P1), Some((true, false)));
    assert_eq!(chan_ts(&s, "#c"), T - 100);
    assert!(s.users[&MESH].channels.is_empty());
}

/// Bursted bans are not limited by IRCu's `MAXBANS` (ircu2 limits only a local user's `MODE`, `channel.c`
/// 3076-3079): a burst of 150 is kept whole. The mesh's hard ceiling (`rules::LIST_CEILING`, "Ban list
/// limits") holds per line and over continuation lines, in an equal, an older (wiping) and a new channel's burst.
#[test]
fn burst_bans_are_kept_up_to_the_ceiling() {
    let masks: Vec<String> = (0..150).map(|i| format!("*!*@{i}.ban.example")).collect();
    let refs: Vec<&str> = masks.iter().map(String::as_str).collect();
    let after = run(
        mesh_channel(T - 50),
        &[ops(
            5,
            vec![burst_op(
                T - 50,
                ChannelModes::default(),
                &[(P1, false, false)],
                &refs,
            )],
        )],
    );
    assert_eq!(
        after.channels["#c"].bans.len(),
        151,
        "150 and the mesh's own"
    );

    let masks: Vec<String> = (0..1100).map(|i| format!("*!*@{i}.ban.example")).collect();
    let refs: Vec<&str> = masks.iter().map(String::as_str).collect();
    let mut events = Vec::new();
    for (i, chunk) in refs.chunks(125).enumerate() {
        events.push(ops(
            5 + i as u64,
            vec![burst_op(
                T - 50,
                ChannelModes::default(),
                &[(P1, false, false)],
                chunk,
            )],
        ));
    }
    let after = run(mesh_channel(T - 50), &events);
    assert_eq!(after.channels["#c"].bans.len(), rules::LIST_CEILING);
    // An older burst (wipes ours) too.
    let after = run(
        mesh_channel(T - 50),
        &[ops(
            5,
            vec![burst_op(
                T - 60,
                ChannelModes::default(),
                &[(P1, false, false)],
                &refs,
            )],
        )],
    );
    assert_eq!(after.channels["#c"].bans.len(), rules::LIST_CEILING);
    // A new channel.
    let after = run(
        linked(),
        &[ops(
            5,
            vec![burst_op(
                T - 60,
                ChannelModes::default(),
                &[(P1, false, false)],
                &refs,
            )],
        )],
    );
    assert_eq!(after.channels["#c"].bans.len(), rules::LIST_CEILING);
    // A line counts its first `LIST_CEILING` bans.
    let mut first: Vec<String> = masks[..rules::LIST_CEILING].to_vec();
    first.sort();
    assert_eq!(
        after.channels["#c"]
            .bans
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        first
    );
}

/// An equal `BURST` adds (`m_burst.c` 361-430); a newer one adds its members without status.
#[test]
fn equal_and_newer_bursts() {
    let s = mesh_channel(T - 50);
    let theirs = ChannelModes {
        limit: Some(5),
        ..ChannelModes::default()
    };
    let eq = run(
        s.clone(),
        &[ops(
            5,
            vec![burst_op(
                T - 50,
                theirs.clone(),
                &[(P1, true, true)],
                &["*!*@*.ban"],
            )],
        )],
    );
    let c = &eq.channels["#c"];
    assert!(c.modes.moderated && c.modes.limit == Some(5));
    assert_eq!(member(&eq, "#c", MESH), Some((true, false)));
    assert_eq!(member(&eq, "#c", P1), Some((true, true)));
    assert_eq!(
        c.bans.keys().cloned().collect::<Vec<_>>(),
        ["*!*@*.ban"],
        "encompassed"
    );
    let newer = run(
        s.clone(),
        &[ops(
            5,
            vec![burst_op(T - 10, theirs, &[(P1, true, true)], &["*!*@x"])],
        )],
    );
    let c = &newer.channels["#c"];
    assert_eq!(strict::ts_of(c.created), T - 50);
    assert_eq!(c.created, s.channels["#c"].created, "our stamp is kept");
    assert!(c.modes.moderated && c.modes.limit.is_none());
    assert_eq!(member(&newer, "#c", P1), Some((false, false)));
    assert_eq!(c.bans.len(), 1);
    // A burst of a new channel creates it; mesh users in a burst are ignored.
    let new = run(
        s,
        &[ops(
            6,
            vec![P10Op::Burst {
                channel: "#new".into(),
                ts: T - 7,
                modes: ChannelModes::default(),
                members: vec![
                    BurstMember {
                        session: P2,
                        op: true,
                        voice: false,
                    },
                    BurstMember {
                        session: MESH,
                        op: true,
                        voice: false,
                    },
                ],
                bans: vec![],
            }],
        )],
    );
    assert_eq!(chan_ts(&new, "#new"), T - 7);
    assert_eq!(member(&new, "#new", P2), Some((true, false)));
    assert_eq!(member(&new, "#new", MESH), None);
}

/// `CREATE` (`m_create.c` 166-232) and `JOIN` (`m_join.c` 406-432).
#[test]
fn create_and_join_follow_their_ts() {
    let s = mesh_channel(T - 50);
    let create = |sid, ts| P10Op::Create {
        session: sid,
        channel: "#c".into(),
        ts,
    };
    // Newer, from a server past its burst: no op.
    let s2 = run(
        s.clone(),
        &[ops(
            1,
            vec![P10Op::EndOfBurst { numeric: HUB }, create(P1, T - 40)],
        )],
    );
    assert_eq!(member(&s2, "#c", P1), Some((false, false)));
    assert_eq!(chan_ts(&s2, "#c"), T - 50);
    // Older: op, and the TS is corrected without a wipe.
    let s3 = run(s.clone(), &[ops(1, vec![create(P1, T - 60)])]);
    assert_eq!(member(&s3, "#c", P1), Some((true, false)));
    assert_eq!(chan_ts(&s3, "#c"), T - 60);
    assert!(s3.channels["#c"].modes.moderated);
    // A new channel.
    let s4 = run(
        s.clone(),
        &[ops(
            1,
            vec![P10Op::Create {
                session: P1,
                channel: "#fresh".into(),
                ts: T - 1,
            }],
        )],
    );
    assert_eq!(member(&s4, "#fresh", P1), Some((true, false)));
    assert_eq!(chan_ts(&s4, "#fresh"), T - 1);
    // JOIN with an older TS wipes modes, ops and voices (not bans).
    let s5 = run(
        s.clone(),
        &[ops(
            1,
            vec![P10Op::Join {
                session: P1,
                channel: "#c".into(),
                ts: Some(T - 70),
            }],
        )],
    );
    assert_eq!(chan_ts(&s5, "#c"), T - 70);
    assert!(!s5.channels["#c"].modes.moderated);
    assert_eq!(member(&s5, "#c", MESH), Some((false, false)));
    assert_eq!(member(&s5, "#c", P1), Some((false, false)));
    assert_eq!(s5.channels["#c"].bans.len(), 1);
    // JOIN with a newer TS: a plain join, whatever the modes (servers are not checked, `ms_join`).
    let s6 = run(
        s,
        &[ops(
            1,
            vec![
                P10Op::Join {
                    session: P1,
                    channel: "#c".into(),
                    ts: Some(T - 10),
                },
                P10Op::Join {
                    session: P2,
                    channel: "#c".into(),
                    ts: None,
                },
                P10Op::Part {
                    session: P2,
                    channel: "#c".into(),
                    reason: "bye".into(),
                },
            ],
        )],
    );
    assert_eq!(chan_ts(&s6, "#c"), T - 50);
    assert!(s6.channels["#c"].modes.moderated);
    assert_eq!(member(&s6, "#c", P1), Some((false, false)));
    assert_eq!(member(&s6, "#c", P2), None);
    let s7 = run(s6, &[ops(2, vec![P10Op::PartAll { session: P1 }])]);
    assert_eq!(member(&s7, "#c", P1), None);
}

/// Channel `MODE` (`m_mode.c` `ms_mode` 205-255, `channel.c` 3515-3552): a server's is forced, a user's needs op;
/// an older TS is taken, a newer one ignores the change.
#[test]
fn channel_mode_ts_and_authority() {
    let s = run(
        mesh_channel(T - 50),
        &[ops(
            1,
            vec![P10Op::Join {
                session: P1,
                channel: "#c".into(),
                ts: Some(T - 50),
            }],
        )],
    );
    let moderated_off = vec![ModeChange::Flag {
        flag: ChanFlag::Moderated,
        on: false,
    }];
    let mode = |by, ts| P10Op::Mode {
        by,
        channel: "#c".into(),
        changes: moderated_off.clone(),
        ts,
    };
    let user = run(s.clone(), &[ops(2, vec![mode(P10Source::User(P1), None)])]);
    assert!(user.channels["#c"].modes.moderated, "P1 is no op");
    let server = run(
        s.clone(),
        &[ops(2, vec![mode(P10Source::Server(HUB), None)])],
    );
    assert!(!server.channels["#c"].modes.moderated);
    let newer = run(
        s.clone(),
        &[ops(2, vec![mode(P10Source::Server(HUB), Some(T - 10))])],
    );
    assert!(newer.channels["#c"].modes.moderated);
    let older = run(
        s.clone(),
        &[ops(2, vec![mode(P10Source::Server(HUB), Some(T - 90))])],
    );
    assert!(!older.channels["#c"].modes.moderated);
    assert_eq!(chan_ts(&older, "#c"), T - 90);
    let opped = run(
        s,
        &[ops(
            2,
            vec![
                P10Op::Mode {
                    by: P10Source::Server(HUB),
                    channel: "#c".into(),
                    changes: vec![op_on(P1)],
                    ts: None,
                },
                mode(P10Source::User(P1), None),
            ],
        )],
    );
    assert!(!opped.channels["#c"].modes.moderated);
    assert_eq!(member(&opped, "#c", P1), Some((true, false)));
}

/// An opped P10 user's `MODE` is forced (`ms_mode`, `m_mode.c` 244-251: `MODE_PARSE_FORCE`): `+R`, which a local
/// user may not set (`channel.c` 3347-3350, `MyUser`), applies, as GNUWorld's X sets it (found by the sim).
#[test]
fn an_opped_p10_users_mode_is_forced() {
    let s = run(
        mesh_channel(T - 50),
        &[ops(
            1,
            vec![
                P10Op::Join {
                    session: P1,
                    channel: "#c".into(),
                    ts: Some(T - 50),
                },
                P10Op::Mode {
                    by: P10Source::Server(HUB),
                    channel: "#c".into(),
                    changes: vec![op_on(P1)],
                    ts: None,
                },
                P10Op::Mode {
                    by: P10Source::User(P1),
                    channel: "#c".into(),
                    changes: vec![ModeChange::Flag {
                        flag: ChanFlag::Registered,
                        on: true,
                    }],
                    ts: Some(T - 50),
                },
            ],
        )],
    );
    assert!(s.channels["#c"].modes.registered);
}

/// `KICK` (`m_kick.c` `ms_kick`): a server's goes through, a user's of a mesh member needs op, a user's of a P10
/// member is the P10 side's own.
#[test]
fn kick_authority() {
    let s = run(
        mesh_channel(T - 50),
        &[ops(
            1,
            vec![
                P10Op::Join {
                    session: P1,
                    channel: "#c".into(),
                    ts: None,
                },
                P10Op::Join {
                    session: P2,
                    channel: "#c".into(),
                    ts: None,
                },
            ],
        )],
    );
    let kick = |by, target| P10Op::Kick {
        by,
        channel: "#c".into(),
        target,
        reason: "x".into(),
    };
    let s1 = run(s.clone(), &[ops(2, vec![kick(P10Source::User(P1), MESH2)])]);
    assert_eq!(member(&s1, "#c", MESH2), Some((false, false)), "no op");
    let s2 = run(s.clone(), &[ops(2, vec![kick(P10Source::User(P1), P2)])]);
    assert_eq!(member(&s2, "#c", P2), None);
    let s3 = run(s.clone(), &[ops(2, vec![kick(P10Source::User(P1), MESH)])]);
    assert_eq!(member(&s3, "#c", MESH), Some((true, false)), "no op");
    // : a kicker the mesh no longer has (a Merge's nick collision removed it before its batch
    // applied) still takes a P10 member out, as the P10 side did (`ms_kick` checks no kicker for a victim behind the
    // kick's link); a mesh member stays, and a mesh user named as the kicker is refused as before.
    let gone = run(
        s.clone(),
        &[ops(
            2,
            vec![P10Op::Quit {
                session: P1,
                reason: "x".into(),
            }],
        )],
    );
    let s4 = run(gone.clone(), &[ops(3, vec![kick(P10Source::User(P1), P2)])]);
    assert_eq!(member(&s4, "#c", P2), None);
    let s5 = run(gone, &[ops(3, vec![kick(P10Source::User(P1), MESH2)])]);
    assert_eq!(member(&s5, "#c", MESH2), Some((false, false)));
    let s6 = run(s.clone(), &[ops(2, vec![kick(P10Source::User(MESH), P2)])]);
    assert_eq!(member(&s6, "#c", P2), Some((false, false)));
    let s7 = run(s, &[ops(2, vec![kick(P10Source::Server(HUB), MESH)])]);
    assert_eq!(member(&s7, "#c", MESH), None);
}

/// `OPMODE`/`CLEARMODE` (`m_opmode.c`, `m_clearmode.c`): a server's is forced; a P10 user's needs `OPMODE` in the
/// configured class.
#[test]
fn opmode_and_clearmode() {
    let s = mesh_channel(T - 50);
    let clear = |by| P10Op::ClearMode {
        by,
        channel: "#c".into(),
        modes: "mob".into(),
    };
    let s1 = run(s.clone(), &[ops(2, vec![clear(P10Source::User(P1))])]);
    assert!(s1.channels["#c"].modes.moderated);
    let s2 = run(s.clone(), &[ops(2, vec![clear(P10Source::Server(HUB))])]);
    let c = &s2.channels["#c"];
    assert!(!c.modes.moderated && c.bans.is_empty());
    assert_eq!(member(&s2, "#c", MESH), Some((false, false)));
    let s3 = run(
        s,
        &[ops(
            2,
            vec![
                P10Op::UserMode {
                    session: P1,
                    changes: vec![UserModeChange::Oper {
                        grant: OperGrant::Service {
                            class: "oper".into(),
                            scope: None,
                        },
                    }],
                },
                P10Op::OpMode {
                    by: P10Source::User(P1),
                    channel: "#c".into(),
                    changes: vec![ModeChange::Flag {
                        flag: ChanFlag::Moderated,
                        on: false,
                    }],
                },
            ],
        )],
    );
    assert!(!s3.channels["#c"].modes.moderated);
}

/// `TOPIC` (`m_topic.c` `ms_topic` 197-208): ignored when our channel is older than the given channel TS or our
/// topic newer than the given topic TS; no op needed.
#[test]
fn topic_follows_its_ts() {
    let s = run(
        mesh_channel(T - 50),
        &[mesh_event(
            MESH,
            (T - 30) * 1000,
            Payload::ChannelTopic {
                session: MESH,
                channel: "#c".into(),
                text: "mesh".into(),
            },
        )],
    );
    let topic = |chan_ts, topic_ts| P10Op::Topic {
        by: P10Source::User(P1),
        channel: "#c".into(),
        chan_ts,
        topic_ts,
        setter: Some("pone".into()),
        text: "p10".into(),
    };
    let text = |s: &State| s.channels["#c"].topic.as_ref().map(|t| t.text.clone());
    assert_eq!(
        text(&run(
            s.clone(),
            &[ops(1, vec![topic(Some(T - 10), Some(T - 5))])]
        ))
        .as_deref(),
        Some("mesh")
    );
    assert_eq!(
        text(&run(
            s.clone(),
            &[ops(1, vec![topic(Some(T - 50), Some(T - 40))])]
        ))
        .as_deref(),
        Some("mesh")
    );
    let set = run(s, &[ops(1, vec![topic(Some(T - 50), Some(T - 20))])]);
    let t = set.channels["#c"].topic.as_ref().expect("topic");
    assert_eq!((t.text.as_str(), t.set_by.as_str()), ("p10", "pone"));
    assert_eq!(strict::ts_of(t.set_at), T - 20);
}

/// `INVITE` from a P10 user; G-lines and jupes from the P10 side by `lastmod` (P11.md §10): newer applies, an equal or
/// older one changes nothing.
#[test]
fn invite_gline_and_jupe() {
    let s = mesh_channel(T - 50);
    let s = run(
        s,
        &[ops(
            1,
            vec![P10Op::Invite {
                by: P1,
                target: P2,
                channel: "#c".into(),
            }],
        )],
    );
    assert!(s.channels["#c"].invites.contains(&P2));
    // A `BURST` that lists the invited user makes it a member: the invite is used up, as a join uses it
    // (`m_join.c` 294), and no member stays invited.
    let ts = chan_ts(&s, "#c");
    let joined = run(
        s.clone(),
        &[ops(
            2,
            vec![burst_op(
                ts,
                ChannelModes::default(),
                &[(P2, false, false)],
                &[],
            )],
        )],
    );
    assert!(joined.channels["#c"].members.contains_key(&P2));
    assert!(!joined.channels["#c"].invites.contains(&P2));
    let gline = |lastmod, reason: &str| P10Op::Gline {
        by: P10Source::Server(HUB),
        mask: "*@10.1.1.2".into(),
        active: Some(true),
        expire_ms: T * 1000 + 3_600_000,
        lifetime_ms: 0,
        lastmod,
        reason: reason.into(),
    };
    let s = run(s, &[ops(2, vec![gline(T - 5, "first")])]);
    let key = s.glines.keys().next().cloned().expect("a G-line");
    assert_eq!(s.glines[&key].reason, "first");
    assert!(!s.users.contains_key(&MESH2), "enforced (do_gline)");
    let s = run(
        s,
        &[
            ops(3, vec![gline(T - 6, "older")]),
            ops(4, vec![gline(T - 5, "equal")]),
        ],
    );
    assert_eq!(s.glines[&key].reason, "first");
    let s = run(s, &[ops(5, vec![gline(T - 4, "newer")])]);
    assert_eq!(s.glines[&key].reason, "newer");
    assert_eq!(strict::ts_of(s.glines[&key].lastmod), T - 4);
    // A P10 user without GLINE in its class: nothing.
    let by_user = P10Op::Gline {
        by: P10Source::User(P1),
        mask: "*@other".into(),
        active: Some(true),
        expire_ms: T * 1000 + 3_600_000,
        lifetime_ms: 0,
        lastmod: T,
        reason: "r".into(),
    };
    let s2 = run(s.clone(), &[ops(6, vec![by_user])]);
    assert_eq!(s2.glines.len(), 1);
    // Jupes: not of a member or of our own name.
    let jupe = |server: &str| P10Op::Jupe {
        by: P10Source::Server(HUB),
        server: server.into(),
        active: true,
        expire_ms: T * 1000 + 3_600_000,
        lastmod: T,
        reason: "r".into(),
    };
    let s3 = run(
        s,
        &[ops(
            7,
            vec![
                jupe("s2"),
                jupe("mesh.example.net"),
                jupe("old.example.net"),
            ],
        )],
    );
    assert_eq!(
        s3.jupes.keys().cloned().collect::<Vec<_>>(),
        ["old.example.net"]
    );
}

/// There is no P10 spam filter: an `SL` in a P10 batch changes nothing, whoever sends it and whether or not the
/// signed config has an `[sline]` table.
#[test]
fn a_p10_sline_changes_nothing() {
    let sl = |by: P10Source, pattern: &str| P10Op::Sline {
        by,
        active: true,
        lastmod: T,
        expire: 0,
        types: SlineTypes::ALL,
        pattern: pattern.into(),
    };
    let mut with = bordered();
    if let Some(n) = with.network.as_mut() {
        n.sline = Some(SlineConfig::default());
    }
    let s = run(
        with,
        &[ops(
            0,
            [
                link(),
                vec![nick_op(P1, HUB, 1, "pone", T - 50, "10.0.0.1")],
            ]
            .concat(),
        )],
    );
    let s = run(
        s,
        &[ops(
            1,
            vec![
                sl(P10Source::Server(HUB), "hub"),
                sl(P10Source::Server(LEAF), "leaf"),
                sl(P10Source::User(P1), "user"),
            ],
        )],
    );
    assert!(s.slines.is_empty());
    assert!(s.users.values().any(|u| u.nick == "pone"));
}

// ---- Hooks ----

fn partition(side: &[u32]) -> Event {
    Event {
        origin: origin(side[0], 1),
        seq: 1,
        stamp: stamp_at(side[0], 1, T * 1000 + 50),
        session: None,
        payload: Payload::Partition {
            side: side.iter().map(|s| ServerId(*s)).collect(),
            cut: BTreeMap::new(),
        },
    }
}

/// A `Partition` that leaves the border out removes the P10 side (its users go as the far side's users do); one
/// that keeps it changes nothing of it.
#[test]
fn partition_without_the_border_removes_the_p10_side() {
    let s = run(linked(), &[mesh_user(MESH, "meshy", T - 99, "u", "")]);
    let far = run(s.clone(), &[partition(&[2, 3])]);
    assert!(far.p10.is_empty());
    assert_eq!(far.users.keys().copied().collect::<Vec<_>>(), [MESH]);
    let near = run(s.clone(), &[partition(&[1, 2])]);
    assert_eq!(near.p10, s.p10);
    assert!(near.users.contains_key(&P1));
}

/// The `Partition` alone keeps the P10 side of a cut-off border (its users are soft); the `Netsplit` of the border's
/// server removes it.
#[test]
fn the_netsplit_of_the_border_removes_the_p10_side() {
    let s = run(linked(), &[mesh_user(MESH, "meshy", T - 99, "u", "")]);
    let mut soft = s.clone();
    apply(&mut soft, &partition(&[2, 3]));
    assert_eq!(soft.p10, s.p10);
    assert!(soft.users.contains_key(&P1));
    let mut gone = soft.clone();
    let mut netsplit = partition(&[2, 3]);
    netsplit.seq += 1;
    netsplit.payload = Payload::Netsplit {
        servers: soft.soft_split.keys().copied().collect(),
    };
    apply(&mut gone, &netsplit);
    assert!(gone.p10.is_empty());
    assert_eq!(gone.users.keys().copied().collect::<Vec<_>>(), [MESH]);
}

/// `ServerRestarted` of the border's incarnation removes the P10 side.
#[test]
fn border_restart_removes_the_p10_side() {
    let s = linked();
    let restart = |old| Event {
        origin: origin(2, 1),
        seq: 1,
        stamp: stamp_at(2, 1, T * 1000 + 60),
        session: None,
        payload: Payload::ServerRestarted {
            server: ServerId(BORDER),
            old_incarnation: Incarnation(old),
        },
    };
    let after = run(s.clone(), &[restart(0)]);
    assert_eq!(after.p10, s.p10, "an older incarnation");
    let after = run(s, &[restart(1)]);
    assert!(after.p10.is_empty() && after.users.is_empty());
}

const SECRET: [u8; 32] = [7; 32];

fn admin_key() -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&SECRET)
        .verifying_key()
        .to_bytes()
}

/// The fixture network as a signed config, so a merge keeps it (`netconfig::merge_chains`).
fn signed(n: &NetConfig, wall: u64) -> Event {
    Event {
        origin: origin(2, 1),
        seq: wall,
        stamp: stamp_at(2, 1, wall),
        session: None,
        payload: Payload::NetworkConfig {
            config: n.clone(),
            signature: n.sign(&SECRET),
            votes: 3,
        },
    }
}

fn signed_base() -> NetConfig {
    let mut n = network(Some(p10_config()));
    n.admin_key = admin_key();
    n
}

/// With the fixture network applied from a signed config.
fn chained() -> State {
    let genesis = State {
        ..State::genesis(Some(admin_key()))
    };
    run(genesis, &[signed(&signed_base(), 1)])
}

/// A signed config that moves the border, renames or renumbers our P10 server or drops the table removes the P10
/// side (the old link is gone); one that only changes the operator class re-grants the P10 operators.
#[test]
fn config_changes_remove_or_keep_the_p10_side() {
    let base = signed_base();
    let mut op = nick_op(SessionId(0xf7), HUB, 7, "oper", T - 3, "");
    if let P10Op::Nick { oper, .. } = &mut op {
        *oper = true;
    }
    let s = run(chained(), &[ops(0, [link(), vec![op]].concat())]);
    assert_eq!(s.users.len(), 1);
    let next = |f: &dyn Fn(&mut P10Config)| {
        let mut n = base.clone();
        n.version = 2;
        if let Some(p) = n.p10.as_mut() {
            f(p);
        }
        n
    };
    for (what, n) in [
        ("gateway", {
            let mut n = next(&|p| p.gateway = "s4".into());
            n.members.push(NetMember {
                name: "s4".into(),
                ..net_member(BORDER)
            });
            n.members.last_mut().expect("s4").id = ServerId(4);
            n.links.push(NetLink {
                a: "s4".into(),
                b: "s2".into(),
            });
            n
        }),
        ("name", next(&|p| p.name = "other.example.net".into())),
        ("numeric", next(&|p| p.numeric = ServerNumeric(10))),
        ("dropped", {
            let mut n = next(&|_| {});
            n.p10 = None;
            // A gateway member exists only with a `p10` table: s1 becomes a hub.
            n.members[0].role = NetRole::Hub;
            n
        }),
    ] {
        let after = run(s.clone(), &[signed(&n, T * 1000 + 100)]);
        assert!(after.p10.is_empty() && after.users.is_empty(), "{what}");
    }
    let class = next(&|p| p.oper_class = "admin".into());
    let after = run(s, &[signed(&class, T * 1000 + 100)]);
    assert_eq!(
        after.users[&SessionId(0xf7)].oper,
        Some(OperGrant::Service {
            class: "admin".into(),
            scope: None
        })
    );
}

/// A merge keeps the P10 side of the side holding the border, with its users, in whatever order the sides come.
#[test]
fn merge_keeps_the_border_sides_p10_state() {
    let s = run(
        chained(),
        &[
            ops(0, link()),
            ops(1, vec![nick_op(P1, HUB, 1, "pone", T - 50, "10.0.0.1")]),
        ],
    );
    let s = run(s, &[mesh_user(MESH, "meshy", T - 99, "u", "")]);
    let near = run(s.clone(), &[partition(&[1])]);
    let far = run(
        s,
        &[
            partition(&[2, 3]),
            mesh_user(MESH2, "meshy2", T - 9, "u", ""),
        ],
    );
    assert!(far.p10.is_empty() && !near.p10.is_empty());
    let a = SideState {
        state: near.clone(),
    };
    let b = SideState { state: far };
    let m1 = merge_sides(&[a.clone(), b.clone()]).state;
    let m2 = merge_sides(&[b, a]).state;
    assert_eq!(m1, m2);
    assert_eq!(m1.p10, near.p10);
    assert!(m1.users.contains_key(&P1) && m1.users.contains_key(&MESH2));
    assert_eq!(m1.p10_invariants(), Ok(()));
}

/// A merge keeps per pattern the S-line with the later `lastmod` (a lattice, as G-lines), from either side.
#[test]
fn merge_keeps_the_latest_slines() {
    let rec = |pattern: &str, lastmod: u64, active: bool| ircu3_core::sline::Sline {
        pattern: pattern.into(),
        active,
        lastmod: stamp_at(BORDER, 1, lastmod * 1000),
        expire: 0,
        types: SlineTypes::ALL,
        set_by: "hub.example.net".into(),
    };
    let base = run(chained(), &[ops(0, link())]);
    let mut near = run(base.clone(), &[partition(&[1])]);
    let mut far = run(base, &[partition(&[2, 3])]);
    near.slines.insert("a".into(), rec("a", T - 5, true));
    near.slines.insert("b".into(), rec("b", T - 5, true));
    far.slines.insert("a".into(), rec("a", T - 1, false));
    far.slines.insert("c".into(), rec("c", T - 9, true));
    let a = SideState { state: near };
    let b = SideState { state: far };
    let m1 = merge_sides(&[a.clone(), b.clone()]).state;
    let m2 = merge_sides(&[b, a]).state;
    assert_eq!(m1, m2);
    assert_eq!(
        m1.slines.keys().cloned().collect::<Vec<_>>(),
        ["a", "b", "c"]
    );
    assert!(!m1.slines["a"].active, "the later version");
}

// ---- Handoff fence ----

/// Config 2 of the signed fixture network: the P10 link moves from s1 to a new gateway member s4 (linked to s2).
fn moved_to_s4() -> NetConfig {
    let mut n = signed_base();
    n.version = 2;
    if let Some(p) = n.p10.as_mut() {
        p.gateway = "s4".into();
    }
    n.members.push(NetMember {
        name: "s4".into(),
        ..net_member(BORDER)
    });
    n.members.last_mut().expect("s4").id = ServerId(4);
    n.links.push(NetLink {
        a: "s4".into(),
        b: "s2".into(),
    });
    n
}

/// The stamp of the config event that moves the link in [`fenced`].
const MOVE_MS: u64 = T * 1000 + 100;

/// The fenced previous gateways of `s`, with the stamps that moved the link away from each.
fn fences(s: &State) -> Vec<(OriginId, Stamp)> {
    s.p10.fenced().collect()
}

/// s1 linked (incarnation 1), then config 2 moves the link to s4.
fn fenced() -> State {
    let s = run(chained(), &[ops(0, link())]);
    run(s, &[signed(&moved_to_s4(), MOVE_MS)])
}

fn restarted(server: u32, old: u64) -> Event {
    Event {
        origin: origin(2, 1),
        seq: 2,
        stamp: stamp_at(2, 1, MOVE_MS + 10),
        session: None,
        payload: Payload::ServerRestarted {
            server: ServerId(server),
            old_incarnation: Incarnation(old),
        },
    }
}

/// A config that moves the P10 link records the old gateway, with the incarnation that linked, and the config's
/// stamp; the P10 side goes as before. A config that leaves the gateway alone sets nothing.
#[test]
fn moving_the_link_sets_the_handoff_fence() {
    let s = fenced();
    assert!(s.p10.is_empty(), "the P10 side goes with the old link");
    assert_eq!(fences(&s), [(origin(BORDER, 1), stamp_at(2, 1, MOVE_MS))]);
    let mut same = signed_base();
    same.version = 2;
    same.limits.nicklen = 12;
    let s = run(chained(), &[ops(0, link()), signed(&same, MOVE_MS)]);
    assert_eq!(fences(&s), []);
    assert!(!s.p10.is_empty());
}

/// Without a P10 side the fence names the newest incarnation the state knows of the old gateway: here none linked
/// and it has no users, so the lowest one not known to have restarted.
#[test]
fn an_unlinked_gateway_is_fenced_at_its_known_incarnation() {
    let s = run(chained(), &[restarted(BORDER, 4)]);
    let s = run(s, &[signed(&moved_to_s4(), MOVE_MS)]);
    assert_eq!(
        fences(&s).into_iter().map(|(o, _)| o).collect::<Vec<_>>(),
        [origin(BORDER, 5)]
    );
}

/// A `ServerRestarted` covering the fenced incarnation moves the fence on to the incarnations above it (the new one
/// may hold a state from before the move), keeping the stamp; one of an older incarnation, or of another server,
/// changes nothing.
#[test]
fn a_restart_of_the_old_gateway_moves_the_fence_to_its_new_incarnation() {
    let s = fenced();
    let fence = fences(&s);
    let older = run(s.clone(), &[restarted(BORDER, 0)]);
    assert_eq!(fences(&older), fence);
    let other = run(s.clone(), &[restarted(2, 1)]);
    assert_eq!(fences(&other), fence);
    let after = run(s, &[restarted(BORDER, 1)]);
    assert_eq!(
        fences(&after),
        [(origin(BORDER, 2), stamp_at(2, 1, MOVE_MS))]
    );
}

/// No `Partition` lifts the fence, not even one whose side keeps every other hub of the config (s2, s3) and not
/// the old gateway: a hub of that side may not hold the move yet and could confirm the old gateway's lease under
/// the old config once it leaves the side. A hub split and a side keeping the old gateway leave it alone as well.
#[test]
fn no_partition_lifts_the_fence() {
    let s = fenced();
    let fence = fences(&s);
    for side in [&[2, 3, 4][..], &[2, 4], &[1, 2, 3]] {
        assert_eq!(
            fences(&run(s.clone(), &[partition(side)])),
            fence,
            "{side:?}"
        );
    }
    // A config that makes the old gateway a hub.
    let mut hubbed = moved_to_s4();
    hubbed.members[0].role = NetRole::Hub;
    hubbed.members[0].votes = 1;
    let s = run(chained(), &[ops(0, link()), signed(&hubbed, MOVE_MS)]);
    assert_eq!(fences(&s).len(), 1);
    let full = run(s, &[partition(&[2, 3, 4])]);
    assert_eq!(fences(&full).len(), 1);
}

/// A config moving the link back to the fenced gateway lifts the fence on it, and fences the gateway it leaves.
#[test]
fn moving_the_link_back_fences_the_other_gateway() {
    let mut back = moved_to_s4();
    back.version = 3;
    if let Some(p) = back.p10.as_mut() {
        p.gateway = "s1".into();
    }
    let s = run(fenced(), &[signed(&back, MOVE_MS + 50)]);
    assert_eq!(fences(&s), [(origin(4, 0), stamp_at(2, 1, MOVE_MS + 50))]);
}

/// An old gateway the state's side has already cut off from every other hub is fenced all the same (at the lowest
/// incarnation not known to have restarted: the `Partition` dropped the P10 side it linked): the side may still list
/// a hub that is gone without the config, which can rejoin the old gateway and confirm its lease.
#[test]
fn a_cut_off_gateway_is_fenced() {
    let s = run(chained(), &[ops(0, link()), partition(&[2, 3])]);
    let s = run(s, &[signed(&moved_to_s4(), MOVE_MS)]);
    assert_eq!(fences(&s), [(origin(BORDER, 0), stamp_at(2, 1, MOVE_MS))]);
}

/// A merge fences, at the Merge's stamp, the gateway a side's config still names when the merged config names
/// another: that side may hold it linked until it applies the Merge. In either order; without a stamp (no Merge
/// event) only the sides' fences carry over.
#[test]
fn a_merge_fences_the_gateway_a_side_still_names() {
    let base = run(chained(), &[ops(0, link())]);
    let near = run(base.clone(), &[partition(&[1])]);
    let far = run(base, &[partition(&[2, 3]), signed(&moved_to_s4(), MOVE_MS)]);
    let moved = [(origin(BORDER, 0), stamp_at(2, 1, MOVE_MS))];
    assert_eq!(fences(&far), moved);
    let at = stamp_at(3, 1, MOVE_MS + 500);
    let a = SideState { state: near };
    let b = SideState { state: far };
    let m1 = merge_sides_at(&[a.clone(), b.clone()], Some(at)).state;
    let m2 = merge_sides_at(&[b.clone(), a.clone()], Some(at)).state;
    assert_eq!(m1, m2);
    let gateway = m1.network.as_ref().and_then(|n| n.p10.as_ref());
    assert_eq!(gateway.map(|p| p.gateway.as_str()), Some("s4"));
    assert_eq!(fences(&m1), [(origin(BORDER, 1), at)]);
    assert_eq!(fences(&merge_sides(&[a, b]).state), moved);
}

/// A merge keeps the sides' fence across a hub split (neither side holds every hub).
#[test]
fn a_merge_keeps_the_sides_fence() {
    let s = fenced();
    let fence = fences(&s);
    let near = run(s.clone(), &[partition(&[1, 2])]);
    let far = run(s, &[partition(&[3, 4])]);
    assert_eq!(fences(&near), fence);
    assert_eq!(fences(&far), fence);
    let at = stamp_at(3, 1, MOVE_MS + 500);
    let sides = [SideState { state: near }, SideState { state: far }];
    assert_eq!(fences(&merge_sides_at(&sides, Some(at)).state), fence);
}

/// [`moved_to_s4`], then config 3 moves the link on from s4 to s5 (a new gateway member linked to s3).
fn moved_on_to_s5() -> NetConfig {
    let mut n = moved_to_s4();
    n.version = 3;
    if let Some(p) = n.p10.as_mut() {
        p.gateway = "s5".into();
    }
    n.members.push(NetMember {
        name: "s5".into(),
        ..net_member(BORDER)
    });
    n.members.last_mut().expect("s5").id = ServerId(5);
    n.links.push(NetLink {
        a: "s5".into(),
        b: "s3".into(),
    });
    n
}

/// Two moves in quick succession (s1 to s4, then s4 to s5 before s1 is known to have closed its link): each old
/// gateway is fenced with the stamp of the config that moved the link away from it, and the second move does not
/// lift the first fence.
#[test]
fn two_moves_in_quick_succession_fence_both_old_gateways() {
    let s = run(fenced(), &[signed(&moved_on_to_s5(), MOVE_MS + 50)]);
    assert_eq!(
        fences(&s),
        [
            (origin(BORDER, 1), stamp_at(2, 1, MOVE_MS)),
            (origin(4, 0), stamp_at(2, 1, MOVE_MS + 50)),
        ]
    );
    // Moving the link back to s1 lifts its fence only.
    let mut back = moved_on_to_s5();
    back.version = 4;
    if let Some(p) = back.p10.as_mut() {
        p.gateway = "s1".into();
    }
    let s = run(s, &[signed(&back, MOVE_MS + 60)]);
    assert_eq!(
        fences(&s),
        [
            (origin(4, 0), stamp_at(2, 1, MOVE_MS + 50)),
            (origin(5, 0), stamp_at(2, 1, MOVE_MS + 60)),
        ]
    );
}

/// Each fence has its own rules: a restart of the second old gateway moves its fence on and leaves the first alone;
/// a `Partition` cutting off the first (isolated from every hub) keeps both.
#[test]
fn each_old_gateway_fence_follows_its_own_rule() {
    let s = run(fenced(), &[signed(&moved_on_to_s5(), MOVE_MS + 50)]);
    let isolated = run(s.clone(), &[partition(&[2, 3, 4, 5])]);
    assert_eq!(fences(&isolated), fences(&s));
    let restarted_s4 = run(s, &[restarted(4, 0)]);
    assert_eq!(
        fences(&restarted_s4),
        [
            (origin(BORDER, 1), stamp_at(2, 1, MOVE_MS)),
            (origin(4, 1), stamp_at(2, 1, MOVE_MS + 50)),
        ]
    );
}

/// A merge keeps every side's fences: the near side holds the fence on s1; the far side cut s1 off (keeping its
/// fence) and moved the link on from s4 to s5. The merged state fences both old gateways, each server with its
/// latest stamp, also s1, which the merged side cuts off from every other hub.
#[test]
fn a_merge_keeps_every_fence_of_every_side() {
    let s = fenced();
    let near = run(s.clone(), &[partition(&[1, 2, 3])]);
    let far = run(
        s,
        &[
            partition(&[2, 3, 4, 5]),
            signed(&moved_on_to_s5(), MOVE_MS + 50),
        ],
    );
    assert_eq!(
        fences(&near),
        [(origin(BORDER, 1), stamp_at(2, 1, MOVE_MS))]
    );
    assert_eq!(
        fences(&far),
        [
            (origin(BORDER, 1), stamp_at(2, 1, MOVE_MS)),
            (origin(4, 0), stamp_at(2, 1, MOVE_MS + 50)),
        ]
    );
    let at = stamp_at(3, 1, MOVE_MS + 500);
    let a = SideState { state: near };
    let b = SideState { state: far };
    let m1 = merge_sides_at(&[a.clone(), b.clone()], Some(at)).state;
    let m2 = merge_sides_at(&[b, a], Some(at)).state;
    assert_eq!(m1, m2);
    // s1 from the near side; s4 from the far side's move (at MOVE_MS + 50) and as the gateway the near side's config
    // still names (at the Merge): the later stamp.
    assert_eq!(
        fences(&m1),
        [
            (origin(BORDER, 1), stamp_at(2, 1, MOVE_MS)),
            (origin(4, 0), at),
        ]
    );
}

/// `P10HandoffDone` from `from` (server, incarnation) at `wall_ms`, naming the fence `(gateway, incarnation,
/// stamp)`.
fn handoff_done(from: (u32, u64), wall_ms: u64, fence: (u32, u64, Stamp)) -> Event {
    Event {
        origin: origin(from.0, from.1),
        seq: wall_ms,
        stamp: stamp_at(from.0, from.1, wall_ms),
        session: None,
        payload: Payload::P10HandoffDone {
            gateway: ServerId(fence.0),
            incarnation: Incarnation(fence.1),
            stamp: fence.2,
        },
    }
}

/// The fence of [`fenced`]: s1's linking incarnation, at the move's stamp.
fn s1_fence() -> (u32, u64, Stamp) {
    (BORDER, 1, stamp_at(2, 1, MOVE_MS))
}

/// The configured gateway's `P10HandoffDone` lifts the fence it names; a later `Partition` (even one cutting the
/// old gateway off from every hub) or a restart of the old gateway does not bring it back.
#[test]
fn the_gateway_lifts_a_passed_fence() {
    let s = run(fenced(), &[handoff_done((4, 1), MOVE_MS + 20, s1_fence())]);
    assert_eq!(fences(&s), []);
    let s = run(s, &[partition(&[2, 3, 4]), restarted(BORDER, 1)]);
    assert_eq!(fences(&s), []);
}

/// Only the configured gateway lifts a fence, and only one that matches exactly: from another member, from an
/// incarnation of the gateway known to have restarted, for another incarnation (the fence moved on with a restart)
/// or another stamp, `P10HandoffDone` changes nothing. Of two fences it lifts the one it names.
#[test]
fn a_handoff_done_lifts_only_the_matching_fence_from_the_gateway() {
    let s = fenced();
    let fence = fences(&s);
    let at = MOVE_MS + 20;
    assert_eq!(
        fences(&run(s.clone(), &[handoff_done((2, 1), at, s1_fence())])),
        fence,
        "a hub"
    );
    assert_eq!(
        fences(&run(
            s.clone(),
            &[restarted(4, 1), handoff_done((4, 1), at, s1_fence())]
        )),
        fence,
        "a restarted incarnation of the gateway"
    );
    let moved_on = run(s.clone(), &[restarted(BORDER, 1)]);
    assert_eq!(
        fences(&run(
            moved_on.clone(),
            &[handoff_done((4, 2), at, s1_fence())]
        )),
        fences(&moved_on),
        "the fence moved on to s1's next incarnation"
    );
    let other_stamp = (BORDER, 1, stamp_at(2, 1, MOVE_MS + 1));
    assert_eq!(
        fences(&run(s.clone(), &[handoff_done((4, 1), at, other_stamp)])),
        fence,
        "another stamp"
    );
    let two = run(s, &[signed(&moved_on_to_s5(), MOVE_MS + 50)]);
    assert_eq!(
        fences(&run(
            two.clone(),
            &[handoff_done((4, 1), MOVE_MS + 60, s1_fence())]
        )),
        fences(&two),
        "s4 is no longer the gateway"
    );
    assert_eq!(
        fences(&run(two, &[handoff_done((5, 1), MOVE_MS + 60, s1_fence())])),
        [(origin(4, 0), stamp_at(2, 1, MOVE_MS + 50))]
    );
}

/// A fence lifted on one side stays lifted across a merge only if no side brings it back: a side that still holds
/// it keeps it (the gateway lifts it again once the merged branch shows the evidence), and a side whose config still
/// names the old gateway fences it at the Merge's stamp. Two sides that both lifted it merge without it.
#[test]
fn a_merge_keeps_a_fence_any_side_still_holds() {
    let done = handoff_done((4, 1), MOVE_MS + 20, s1_fence());
    let lifted = run(fenced(), &[partition(&[2, 3, 4]), done.clone()]);
    assert_eq!(fences(&lifted), []);
    let at = stamp_at(3, 1, MOVE_MS + 500);
    let merged = |other: State| {
        let sides = [
            SideState {
                state: lifted.clone(),
            },
            SideState { state: other },
        ];
        let m1 = merge_sides_at(&sides, Some(at)).state;
        let m2 = merge_sides_at(&[sides[1].clone(), sides[0].clone()], Some(at)).state;
        assert_eq!(m1, m2);
        fences(&m1)
    };
    let holding = run(fenced(), &[partition(&[1])]);
    assert_eq!(merged(holding), fences(&fenced()));
    let unmoved = run(run(chained(), &[ops(0, link())]), &[partition(&[1])]);
    assert_eq!(merged(unmoved), [(origin(BORDER, 1), at)]);
    let also_lifted = run(fenced(), &[partition(&[1]), done]);
    assert_eq!(merged(also_lifted), []);
}

// ---- Properties ----

fn arb_modes() -> impl Strategy<Value = ChannelModes> {
    (
        any::<[bool; 8]>(),
        proptest::option::of(prop_oneof![Just("a"), Just("b"), Just("B")].prop_map(String::from)),
        proptest::option::of(1u32..4),
    )
        .prop_map(|(f, key, limit)| {
            let mut m = ChannelModes {
                invite_only: f[0],
                moderated: f[1],
                no_external: f[2],
                topic_ops: f[3],
                secret: f[4],
                private: f[5] && !f[4],
                key,
                limit,
                reg_only: f[6],
                tls_only: f[7],
                ..ChannelModes::default()
            };
            if m.secret {
                m.private = false;
            }
            m
        })
}

/// Casefolded ban masks, some encompassing others.
fn arb_ban() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("*!*@a"),
        Just("*!*@*"),
        Just("*!*@b"),
        Just("n!*@*"),
        Just("*!u@a")
    ]
    .prop_map(String::from)
}

/// One side's channel: members `base..base+n` with status and net-ride traits, some bans.
fn arb_side(base: u8) -> impl Strategy<Value = (BurstChannel<u8>, BTreeMap<u8, RiderTraits>)> {
    (
        0u64..12,
        arb_modes(),
        proptest::collection::vec((any::<bool>(), any::<bool>(), any::<[bool; 3]>()), 1..5),
        proptest::collection::btree_set(arb_ban(), 0..3),
    )
        .prop_map(move |(ts, modes, members, bans)| {
            let mut ch = BurstChannel {
                ts: 100 + ts,
                modes,
                members: BTreeMap::new(),
                bans,
            };
            let mut traits = BTreeMap::new();
            for (i, (op, voice, t)) in members.into_iter().enumerate() {
                let k = base + i as u8;
                ch.members.insert(k, (op, voice));
                traits.insert(
                    k,
                    RiderTraits {
                        oper: t[0],
                        account: t[1],
                        tls: t[2],
                    },
                );
            }
            (ch, traits)
        })
}

proptest! {
    /// Both sides of a P10 junction converge (p10-border.md §8 "strict merge symmetric"): each side applies the
    /// other's `BURST` to its channel with ircu2's rules (`strict::burst`, kicking only its own net riders), then the
    /// other side's Net Rider KICKs; both end with the same TS, modes, members with status, and bans.
    #[test]
    fn strict_bursts_converge_on_both_sides(
        (a, at) in arb_side(0),
        (b, bt) in arb_side(100),
    ) {
        let a_side = strict::burst(&a, &b, |k| at.get(k).copied());
        let b_side = strict::burst(&b, &a, |k| bt.get(k).copied());
        let mut a_final = a_side.channel.clone();
        let mut b_final = b_side.channel.clone();
        for k in &b_side.riders {
            a_final.members.remove(k);
        }
        for k in &a_side.riders {
            b_final.members.remove(k);
        }
        prop_assert_eq!(&a_final, &b_final);
        // Only the newer side kicks, and only its own members.
        prop_assert!(a_side.riders.is_empty() || a.ts > b.ts);
        prop_assert!(b_side.riders.is_empty() || b.ts > a.ts);
        prop_assert!(a_side.riders.iter().all(|k| a.members.contains_key(k)));
    }

    /// Equal-TS mode and ban merges are symmetric (the order of the sides does not matter).
    #[test]
    fn equal_ts_merges_are_symmetric(a in arb_modes(), b in arb_modes(),
        x in proptest::collection::btree_set(arb_ban(), 0..3),
        y in proptest::collection::btree_set(arb_ban(), 0..3)) {
        prop_assert_eq!(strict::merge_modes(&a, &b), strict::merge_modes(&b, &a));
        prop_assert_eq!(strict::merge_bans(&x, &y), strict::merge_bans(&y, &x));
    }

    /// Random P10 batches (and mesh users and joins among them) never panic and keep every state invariant: the nick
    /// index, channel membership, and the P10 side's (its users are users owned by the border, on known servers).
    #[test]
    fn random_p10_batches_keep_the_invariants(batches in proptest::collection::vec(arb_batch(), 1..6)) {
        let start = [mesh_user(MESH, "meshy", T - 20, "u", "10.1.1.1"), mesh_join(MESH, T * 1000 - 5, "#c")];
        let mut s = run(bordered(), &start);
        for (i, (mesh, batch)) in batches.into_iter().enumerate() {
            let e = if mesh {
                mesh_join(MESH, T * 1000 + i as u64, "#c")
            } else {
                ops(i as u64, batch)
            };
            apply(&mut s, &e);
            prop_assert_eq!(s.p10_invariants(), Ok(()));
            // `validate` without the config (set directly here, without a chain): nick index and membership.
            let bare = State { network: None, ..s.clone() };
            prop_assert_eq!(bare.validate().map_err(|e| e.to_string()), Ok(()));
        }
    }
}

fn arb_session() -> impl Strategy<Value = SessionId> {
    prop_oneof![Just(P1), Just(P2), Just(SessionId(0xf3)), Just(MESH)]
}

fn arb_numeric() -> impl Strategy<Value = ServerNumeric> {
    prop_oneof![Just(OURS), Just(HUB), Just(LEAF), Just(ServerNumeric(3))]
}

fn arb_source() -> impl Strategy<Value = P10Source> {
    prop_oneof![
        arb_numeric().prop_map(P10Source::Server),
        arb_session().prop_map(P10Source::User)
    ]
}

fn arb_op() -> impl Strategy<Value = P10Op> {
    let nick = prop_oneof![Just("pone"), Just("meshy"), Just("x")].prop_map(str::to_owned);
    let ts = (T - 10)..(T + 10);
    prop_oneof![
        (arb_numeric(), arb_numeric()).prop_map(|(n, up)| server_op(
            n,
            &format!("s{}.example.net", n.0),
            up
        )),
        arb_numeric().prop_map(|numeric| P10Op::Squit {
            numeric,
            reason: String::new()
        }),
        arb_numeric().prop_map(|numeric| P10Op::EndOfBurst { numeric }),
        (
            arb_session(),
            arb_numeric(),
            0u32..3,
            nick.clone(),
            ts.clone()
        )
            .prop_map(|(s, n, c, nick, ts)| nick_op(s, n, c, &nick, ts, "10.0.0.1")),
        (arb_session(), nick, ts.clone()).prop_map(|(session, nick, ts)| P10Op::NickChange {
            session,
            nick,
            ts
        }),
        arb_session().prop_map(|session| P10Op::Quit {
            session,
            reason: String::new()
        }),
        (arb_source(), arb_session()).prop_map(|(by, target)| P10Op::Kill {
            by,
            target,
            reason: String::new()
        }),
        (
            ts.clone(),
            arb_modes(),
            proptest::collection::vec((arb_session(), any::<bool>(), any::<bool>()), 0..3)
        )
            .prop_map(|(ts, modes, m)| P10Op::Burst {
                channel: "#c".into(),
                ts,
                modes,
                members: m
                    .into_iter()
                    .map(|(session, op, voice)| BurstMember { session, op, voice })
                    .collect(),
                bans: vec!["*!*@x".into()],
            }),
        (arb_session(), ts.clone()).prop_map(|(session, ts)| P10Op::Create {
            session,
            channel: "#c".into(),
            ts
        }),
        (arb_session(), proptest::option::of(ts.clone())).prop_map(|(session, ts)| P10Op::Join {
            session,
            channel: "#c".into(),
            ts
        }),
        arb_session().prop_map(|session| P10Op::PartAll { session }),
        (arb_source(), arb_session()).prop_map(|(by, target)| P10Op::Kick {
            by,
            channel: "#c".into(),
            target,
            reason: String::new(),
        }),
        (arb_source(), arb_session(), proptest::option::of(ts)).prop_map(|(by, target, ts)| {
            P10Op::Mode {
                by,
                channel: "#c".into(),
                changes: vec![
                    op_on(target),
                    ModeChange::Flag {
                        flag: ChanFlag::InviteOnly,
                        on: true,
                    },
                ],
                ts,
            }
        }),
        arb_source().prop_map(|by| P10Op::ClearMode {
            by,
            channel: "#c".into(),
            modes: "ovb".into()
        }),
        (arb_numeric(), arb_session(), 0..3u8).prop_map(|(by, target, m)| P10Op::UserOpMode {
            by,
            target,
            mode: [UserOpMode::Oper, UserOpMode::Deoper, UserOpMode::HideHost][usize::from(m)],
        }),
    ]
}

fn arb_batch() -> impl Strategy<Value = (bool, Vec<P10Op>)> {
    (
        proptest::bool::weighted(0.1),
        proptest::collection::vec(arb_op(), 0..8).prop_map(|ops| [link(), ops].concat()),
    )
}

#[test]
fn p10_invariants_catch_a_dangling_foreign_user() {
    let mut s = linked();
    s.users.remove(&P1);
    s.nicks.remove("pone");
    assert!(s.p10_invariants().is_err());
    let mut s = linked();
    s.users.get_mut(&P1).expect("p1").owner = origin(2, 1);
    assert!(s.p10_invariants().is_err());
}

// ---- Numnicks (p10-border.md "Presentation to P10") ----

/// A session whose first candidate numeric is `c`, and a second one with the same candidate.
fn twins(c: u32) -> (SessionId, SessionId) {
    let a = SessionId(u128::from(c));
    let b = SessionId(u128::from(c) | (1 << 64) | (1 << 96));
    assert_eq!(first_candidate(a), first_candidate(b));
    (a, b)
}

/// Mesh users get a replicated numnick on their member's server when introduced, the next free numeric when theirs
/// is taken, and free it when they leave; P10 users get none.
#[test]
fn numnicks_follow_introductions_and_quits() {
    let (a, b) = twins(0x40);
    let s = run(
        linked(),
        &[
            mesh_user(a, "anna", T, "anna", "10.1.0.1"),
            mesh_user(b, "bert", T + 1, "bert", "10.1.0.2"),
        ],
    );
    let home = NumnickHome::Member(ServerId(2));
    assert_eq!(
        s.numnicks.get(a),
        Some(Numnick {
            home,
            client: ClientNumeric(0x40)
        })
    );
    assert_eq!(
        s.numnicks.get(b).map(|n| n.client),
        Some(ClientNumeric(0x41))
    );
    assert_eq!(s.numnicks.get(P1), None, "a P10 user has its own numerics");
    let s = run(
        s,
        &[mesh_event(
            a,
            (T + 2) * 1000,
            Payload::UserQuit {
                session: a,
                reason: "bye".into(),
            },
        )],
    );
    assert_eq!(s.numnicks.get(a), None);
    assert_eq!(s.numnicks.session(home, ClientNumeric(0x40)), None);
    assert_eq!(s.p10_invariants(), Ok(()));
}

/// Two sides that chose one numnick for two users: the side holding the P10 link keeps its own, whatever the order
/// of the sides; the other user moves to the next free numeric.
#[test]
fn a_merge_keeps_the_linked_sides_numnicks() {
    let (a, b) = twins(0x50);
    // Signed configs, so the merged state keeps the config that names the border.
    let linked_side = run(
        chained(),
        &[ops(0, link()), mesh_user(a, "anna", T, "anna", "10.1.0.1")],
    );
    let other = run(chained(), &[mesh_user(b, "bert", T, "bert", "10.1.0.2")]);
    assert_eq!(
        (
            linked_side.numnicks.get(a).map(|n| n.client),
            other.numnicks.get(b).map(|n| n.client)
        ),
        (Some(ClientNumeric(0x50)), Some(ClientNumeric(0x50)))
    );
    let sides = [
        SideState {
            state: linked_side.clone(),
        },
        SideState {
            state: other.clone(),
        },
    ];
    let merged = merge_sides(&sides).state;
    assert_eq!(
        merged.numnicks.get(a).map(|n| n.client),
        Some(ClientNumeric(0x50))
    );
    assert_eq!(
        merged.numnicks.get(b).map(|n| n.client),
        Some(ClientNumeric(0x51))
    );
    let reversed = merge_sides(&[sides[1].clone(), sides[0].clone()]).state;
    assert_eq!(reversed.numnicks, merged.numnicks);
    assert_eq!(merged.p10_invariants(), Ok(()));
}

/// The certificate fingerprint after a P10 `NICK`'s `+z` (ircu2 `s_user.c` 1282-1284) comes as a `TlsFingerprint` op
/// right after the `Nick` in the same batch; it is the P10 user's under rules 2, when it is well formed and the user
/// is `+z`. On rules 1 it changes nothing.
#[test]
fn nick_introduction_fingerprint_is_kept_under_rules_2() {
    let fp = "0f".repeat(32);
    let nick = |sid: u128, n: u32, name: &str, tls: bool, fingerprint: &str| {
        let mut op = nick_op(SessionId(sid), HUB, n, name, T - 3, "10.0.0.9");
        if let P10Op::Nick { umodes, .. } = &mut op {
            umodes.tls = tls;
        }
        [
            op,
            P10Op::TlsFingerprint {
                session: SessionId(sid),
                fingerprint: fingerprint.to_string(),
            },
        ]
    };
    let rules1 = run(
        linked(),
        &[ops(5, nick(0xf7, 7, "tlsone", true, &fp).to_vec())],
    );
    assert!(rules1.users.contains_key(&SessionId(0xf7)));
    assert!(rules1.tls_fingerprints.is_empty());

    let mut s = linked();
    s.rules_version = 2;
    let s = run(
        s,
        &[ops(
            5,
            [
                nick(0xf7, 7, "tlsone", true, &fp),
                nick(0xf8, 8, "plain", false, &fp),
                nick(0xf9, 9, "upper", true, &fp.to_uppercase()),
            ]
            .concat(),
        )],
    );
    assert_eq!(s.tls_fingerprints.get(&SessionId(0xf7)), Some(&fp));
    assert!(!s.tls_fingerprints.contains_key(&SessionId(0xf8)));
    assert!(!s.tls_fingerprints.contains_key(&SessionId(0xf9)));
    // Not for a mesh user.
    let mut t = s.clone();
    apply(
        &mut t,
        &ops(
            6,
            vec![P10Op::TlsFingerprint {
                session: MESH,
                fingerprint: fp.clone(),
            }],
        ),
    );
    assert!(!t.tls_fingerprints.contains_key(&MESH));
}
