//! IRCu parity in apply: the rules of the operator, user and channel payloads and modes, IRCu's ban, send and join
//! checks, and G-lines.
//!
//! Expected values are written out by hand from the ircu2 sources cited per test; they are never derived from the
//! code under test.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::apply;
use ircu3_core::event::{ChanFlag, Event, ModeChange, Payload, SilenceChange, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::oper::{OperGrant, OperScope, Target};
use ircu3_core::privs::{self, Priv};
use ircu3_core::rules::{self, JoinRefusal};
use ircu3_core::state::{Channel, ChannelModes, Membership, State, User, UserModes};
use proptest::prelude::*;

// ---- Fixtures ----

const ALICE: SessionId = SessionId(0xa1);
const BOB: SessionId = SessionId(0xb0);
const CAROL: SessionId = SessionId(0xca);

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

fn ev(server: u32, wall_ms: u64, session: SessionId, payload: Payload) -> Event {
    Event {
        origin: o(server),
        seq: wall_ms,
        stamp: stamp(server, wall_ms),
        session: Some((session, Generation(0))),
        payload,
    }
}

fn introduce(server: u32, wall: u64, sid: SessionId, nick: &str, ip: &str) -> Event {
    ev(
        server,
        wall,
        sid,
        Payload::UserIntroduce {
            account_id: 0,
            account_flags: 0,
            session: sid,
            nick: nick.into(),
            ident: nick.into(),
            host: format!("{nick}.example"),
            ip: ip.into(),
            realname: format!("{nick} real"),
            account: None,
            umodes: UserModes::default(),
            tls: false,
            invisible: false,
        },
    )
}

fn user_mode(server: u32, wall: u64, sid: SessionId, changes: Vec<UserModeChange>) -> Event {
    ev(
        server,
        wall,
        sid,
        Payload::UserMode {
            session: sid,
            changes,
        },
    )
}

/// `sid` becomes an operator of class `oper` (IRCu's global defaults): network-wide (`global`), or by `OPER` on
/// `server` with a scope of `server` alone (what a local operator was before operator classes).
fn oper(server: u32, wall: u64, sid: SessionId, global: bool) -> Event {
    let grant = if global {
        OperGrant::Service {
            class: "oper".into(),
            scope: None,
        }
    } else {
        scoped(server)
    };
    user_mode(server, wall, sid, vec![UserModeChange::Oper { grant }])
}

/// An `OPER` grant of class `oper` on `server`, scoped to it.
fn scoped(server: u32) -> OperGrant {
    OperGrant::Oper {
        class: "oper".into(),
        scope: Some(OperScope::Servers(vec![ServerId(server)])),
        entry: "admin".into(),
        node: ServerId(server),
    }
}

fn join(server: u32, wall: u64, sid: SessionId, channel: &str, key: Option<&str>) -> Event {
    ev(
        server,
        wall,
        sid,
        Payload::ChannelJoin {
            session: sid,
            channel: channel.into(),
            key: key.map(str::to_owned),
        },
    )
}

fn chan_mode(
    server: u32,
    wall: u64,
    sid: SessionId,
    channel: &str,
    changes: Vec<ModeChange>,
) -> Event {
    ev(
        server,
        wall,
        sid,
        Payload::ChannelMode {
            session: sid,
            channel: channel.into(),
            changes,
        },
    )
}

fn flag(flag: ChanFlag) -> ModeChange {
    ModeChange::Flag { flag, on: true }
}

fn run(mut s: State, events: &[Event]) -> State {
    for e in events {
        apply(&mut s, e);
    }
    s
}

fn plain_user(nick: &str) -> User {
    User {
        nick: nick.into(),
        ident: "id".into(),
        host: "real.example".into(),
        owner: o(1),
        generation: Generation(0),
        realname: "Real Name".into(),
        account: None,
        away: None,
        channels: BTreeSet::new(),
        invisible: false,
        nick_ts: Stamp::ZERO,
        hydra: None,
        ip: "192.0.2.10".into(),
        umodes: UserModes::default(),
        oper: None,
        silence: Vec::new(),
        resume: None,
        bot: false,
        account_meta: Default::default(),
        connected_ms: 0,
    }
}

fn channel_with_bans(bans: &[&str]) -> Channel {
    Channel {
        name: "#c".into(),
        created: Stamp::ZERO,
        members: BTreeMap::new(),
        modes: ChannelModes::default(),
        topic: None,
        bans: bans
            .iter()
            .map(|m| {
                (
                    rules::casefold_rfc1459(m),
                    ircu3_core::state::ListEntry {
                        mask: (*m).into(),
                        set_by: "op".into(),
                        set_at: Stamp::ZERO,
                    },
                )
            })
            .collect(),
        excepts: BTreeMap::new(),
        invites: BTreeSet::new(),
    }
}

// ---- UserIntroduce, user modes, account, silence ----

#[test]
fn user_introduce_carries_ip_modes_and_tls() {
    let mut e = introduce(1, 10, ALICE, "alice", "2001:db8::1");
    if let Payload::UserIntroduce {
        umodes,
        tls,
        invisible,
        account,
        ..
    } = &mut e.payload
    {
        umodes.wallops = true;
        umodes.hidden_host = true;
        umodes.tls = false;
        *tls = true;
        *invisible = true;
        *account = Some("acct".into());
    }
    let s = run(State::new(), &[e]);
    let u = &s.users[&ALICE];
    assert_eq!(u.ip, "2001:db8::1");
    assert!(u.umodes.wallops && u.umodes.hidden_host);
    assert!(u.umodes.tls, "+z follows `tls`");
    assert!(u.invisible);
    assert_eq!(u.account.as_deref(), Some("acct"));
    assert_eq!(u.oper, None, "never an operator at introduction");
    assert_eq!(u.realname, "alice real");
    assert_eq!(s.nicks["alice"], ALICE);
}

/// `+x` needs `FEAT_HOST_HIDING` (ircu2 `s_user.c` 941-943, network-wide here per HIS settings) and there is no `-x`
/// (`s_user.c` 1153-1156 handles only `MODE_ADD`).
#[test]
fn hidden_host_needs_host_hiding_and_cannot_be_removed() {
    let s = run(
        State::new(),
        &[
            introduce(1, 10, ALICE, "alice", "192.0.2.1"),
            user_mode(1, 11, ALICE, vec![UserModeChange::HiddenHost { on: true }]),
            user_mode(1, 12, ALICE, vec![UserModeChange::HiddenHost { on: false }]),
        ],
    );
    assert!(s.users[&ALICE].umodes.hidden_host);
    let mut off = State::new();
    let mut net = test_network();
    net.settings.host_hiding = false;
    off.network = Some(net);
    let s = run(
        off,
        &[
            introduce(1, 10, ALICE, "alice", "192.0.2.1"),
            user_mode(1, 11, ALICE, vec![UserModeChange::HiddenHost { on: true }]),
        ],
    );
    assert!(!s.users[&ALICE].umodes.hidden_host);
}

fn test_network() -> ircu3_core::netconfig::NetConfig {
    use ircu3_core::netconfig::{NetConfig, NetMember, NetRole};
    NetConfig {
        version: 1,
        name: "net".into(),
        admin_key: [0; 32],
        members: (1..=3)
            .map(|id| NetMember {
                id: ServerId(id),
                name: format!("s{id}"),
                role: NetRole::Hub,
                votes: 1,
                address: Some(format!("s{id}:7000")),
                cert_sha256: vec!["ab".repeat(32)],
                key_sha256: Vec::new(),
                client_address: None,
            })
            .collect(),
        links: vec![],
        features: Default::default(),
        limits: Default::default(),
        quorum: Default::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: ircu3_core::oper::default_oper_classes(),
        p10: None,
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    }
}

#[test]
fn the_simple_user_modes_set_and_clear() {
    let on = |on| {
        vec![
            UserModeChange::Wallops { on },
            UserModeChange::Deaf { on },
            UserModeChange::Debug { on },
            UserModeChange::BlockUnauth { on },
            UserModeChange::HideIdle { on },
            UserModeChange::CommonChans { on },
            UserModeChange::ChServ { on },
        ]
    };
    let s = run(
        State::new(),
        &[
            introduce(1, 10, ALICE, "alice", "192.0.2.1"),
            user_mode(1, 11, ALICE, on(true)),
        ],
    );
    let m = s.users[&ALICE].umodes;
    assert_eq!(
        m,
        UserModes {
            wallops: true,
            deaf: true,
            debug: true,
            block_unauth: true,
            hide_idle: true,
            common_chans: true,
            chserv: true,
            ..UserModes::default()
        }
    );
    let s = run(s, &[user_mode(1, 12, ALICE, on(false))]);
    assert_eq!(s.users[&ALICE].umodes, UserModes::default());
}

/// Authority (checked in apply, `apply_user`): `+o` only from the owner's exact origin, only for a
/// class the config defines, an `OPER` grant only naming the emitting server; the grant is stored, the privileges are
/// resolved live (DISPLAY always).
#[test]
fn oper_status_comes_only_from_the_owner_and_is_resolved_live() {
    let s = run(
        State::new(),
        &[introduce(1, 10, ALICE, "alice", "192.0.2.1")],
    );
    // From another server: refused (rule 4, the owner's server). From another incarnation of the owner's server:
    // refused (exact origin).
    let mut other_inc = oper(1, 11, ALICE, true);
    other_inc.origin.incarnation = Incarnation(2);
    other_inc.stamp.incarnation = Incarnation(2);
    let s2 = run(s.clone(), &[oper(2, 11, ALICE, true), other_inc]);
    assert_eq!(s2.users[&ALICE].oper, None);
    // An unknown class, a malformed scope, an OPER grant naming another node: refused.
    let grant = |g: OperGrant| user_mode(1, 12, ALICE, vec![UserModeChange::Oper { grant: g }]);
    let refused = [
        OperGrant::Service {
            class: "nope".into(),
            scope: None,
        },
        OperGrant::Service {
            class: "oper".into(),
            scope: Some(OperScope::Servers(Vec::new())),
        },
        OperGrant::Oper {
            class: "oper".into(),
            scope: None,
            entry: "admin".into(),
            node: ServerId(2),
        },
    ];
    for g in refused {
        let s3 = run(s.clone(), &[grant(g.clone())]);
        assert_eq!(s3.users[&ALICE].oper, None, "{g:?}");
    }
    // The helper class: no KILL, but DISPLAY.
    let s3 = run(
        s.clone(),
        &[grant(OperGrant::Service {
            class: "helper".into(),
            scope: None,
        })],
    );
    let a3 = rules::oper_authority(&s3, &s3.users[&ALICE]).expect("helper");
    assert!(!a3.has(Priv::Kill) && a3.has(Priv::Display));
    // A scoped OPER grant: stored as given.
    let s4 = run(s.clone(), &[oper(1, 13, ALICE, false)]);
    assert_eq!(s4.users[&ALICE].oper, Some(scoped(1)));
    let a4 = rules::oper_authority(&s4, &s4.users[&ALICE]).expect("oper");
    assert_eq!(a4.privs, privs::global_defaults());
    assert!(a4.may(Priv::Kill, Target::Server(ServerId(1))));
    assert!(!a4.may(Priv::Kill, Target::Server(ServerId(2))));
    assert!(!a4.may(Priv::Gline, Target::Network));
    // -o.
    let s5 = run(s4, &[user_mode(1, 14, ALICE, vec![UserModeChange::Deoper])]);
    assert_eq!(s5.users[&ALICE].oper, None);
}

#[test]
fn account_changes_and_silence_list() {
    let s = run(
        State::new(),
        &[
            introduce(1, 10, ALICE, "alice", "192.0.2.1"),
            ev(
                1,
                11,
                ALICE,
                Payload::UserAccount {
                    session: ALICE,
                    account: "acct".into(),
                    id: 0,
                    flags: None,
                },
            ),
        ],
    );
    assert_eq!(s.users[&ALICE].account.as_deref(), Some("acct"));
    let s = run(
        s,
        &[ev(
            1,
            12,
            ALICE,
            Payload::UserAccount {
                session: ALICE,
                account: "other".into(),
                id: 0,
                flags: None,
            },
        )],
    );
    // No rename and no logout (IRCu's account rules, ircu2 `m_account.c` 147-150).
    assert_eq!(s.users[&ALICE].account.as_deref(), Some("acct"));
    // SILENCE: added once (casefolded), removed, at most MAXSILES (ircu2 `FEAT_MAXSILES` 25); the removal in the same
    // event frees a place first (`forward_silences` counts after every `apply_ban`).
    let changes: Vec<SilenceChange> = (0..30)
        .map(|i| SilenceChange {
            mask: format!("*!*@h{i}"),
            on: true,
        })
        .chain([
            SilenceChange {
                mask: "*!*@H0".into(),
                on: true,
            },
            SilenceChange {
                mask: "*!*@H1".into(),
                on: false,
            },
        ])
        .collect();
    let s = run(
        s,
        &[ev(
            1,
            13,
            ALICE,
            Payload::UserSilence {
                session: ALICE,
                changes,
            },
        )],
    );
    let list = &s.users[&ALICE].silence;
    assert_eq!(list.len(), rules::MAX_SILENCE);
    assert_eq!(list[0], "*!*@h0");
    assert!(!list.contains(&"*!*@h1".to_string()));
    assert!(list.contains(&"*!*@h25".to_string()));
    assert!(!list.contains(&"*!*@h26".to_string()));
}

// ---- KILL, OPMODE, CLEARMODE authority ----

/// `m_kill.c`: `KILL` kills anyone, `LOCAL_KILL` only users of the operator's server; a channel service (`+k`) is
/// never killed (`ERR_ISCHANSERVICE`); a non-operator kills nobody.
#[test]
fn kill_authority_table() {
    let base = run(
        State::new(),
        &[
            introduce(1, 10, ALICE, "alice", "192.0.2.1"),
            introduce(1, 11, BOB, "bob", "192.0.2.2"),
            introduce(2, 12, CAROL, "carol", "192.0.2.3"),
        ],
    );
    let kill = |killer, target| {
        ev(
            1,
            20,
            killer,
            Payload::UserKill {
                session: killer,
                target,
                reason: "out".into(),
            },
        )
    };
    let cases: [(Option<bool>, SessionId, bool, bool); 6] = [
        // (killer's oper status: None / scoped to server 1 / network-wide, target, target +k, killed)
        (None, BOB, false, false),
        (Some(false), BOB, false, true),
        (Some(false), CAROL, false, false),
        (Some(true), CAROL, false, true),
        (Some(true), BOB, false, true),
        (Some(true), CAROL, true, false),
    ];
    for (i, (status, target, chserv, killed)) in cases.into_iter().enumerate() {
        let mut s = base.clone();
        if let Some(global) = status {
            s = run(s, &[oper(1, 15, ALICE, global)]);
        }
        if chserv {
            let owner = s.users[&target].owner.server.0;
            s = run(
                s,
                &[user_mode(
                    owner,
                    16,
                    target,
                    vec![UserModeChange::ChServ { on: true }],
                )],
            );
        }
        let s = run(s, &[kill(ALICE, target)]);
        assert_eq!(!s.users.contains_key(&target), killed, "case {i}");
        assert_eq!(s.nicks.len(), s.users.len(), "case {i}");
    }
}

/// A KILL's authority is decided where it sorts in the log, not where it arrived: alice (an operator
/// on server 1) kills bob at 30; carol (an operator on server 2) killed alice at 20, which arrives later. The log
/// rewinds, re-applies, and alice's later KILL finds no killer: bob is back, on every order of arrival.
#[test]
fn a_rewind_voids_an_operators_later_kill() {
    use ircu3_core::log::Log;
    let with_seq = |mut e: Event, seq: u64| {
        e.seq = seq;
        e
    };
    let kill = |server: u32, wall: u64, killer: SessionId, target: SessionId| {
        ev(
            server,
            wall,
            killer,
            Payload::UserKill {
                session: killer,
                target,
                reason: "x".into(),
            },
        )
    };
    let first = [
        with_seq(introduce(1, 10, ALICE, "alice", "192.0.2.1"), 1),
        with_seq(introduce(1, 11, BOB, "bob", "192.0.2.2"), 2),
        with_seq(oper(1, 12, ALICE, true), 3),
        with_seq(kill(1, 30, ALICE, BOB), 4),
        with_seq(introduce(2, 13, CAROL, "carol", "192.0.2.3"), 1),
        with_seq(oper(2, 14, CAROL, true), 2),
    ];
    let late = with_seq(kill(2, 20, CAROL, ALICE), 3);
    let mut log = Log::new(State::new());
    for e in &first {
        log.insert(e.clone());
    }
    assert!(
        !log.state().users.contains_key(&BOB),
        "alice's kill applied"
    );
    log.insert(late.clone());
    let s = log.state();
    assert!(!s.users.contains_key(&ALICE), "carol killed alice at 20");
    assert!(s.users.contains_key(&BOB), "alice's KILL at 30 is void");
    // The same state when everything arrives in stamp order.
    let mut ordered = Log::new(State::new());
    for e in first
        .iter()
        .take(3)
        .chain(&first[4..])
        .chain([&late, &first[3]])
    {
        ordered.insert(e.clone());
    }
    assert_eq!(ordered.hash(), log.hash());
}

/// `m_opmode.c`/`m_clearmode.c`: the `OPMODE` privilege with a network-wide scope; no channel op needed. CLEARMODE removes what its letters name (`do_clearmode` 113-131).
#[test]
fn opmode_and_clearmode_need_the_privilege() {
    let s = run(
        State::new(),
        &[
            introduce(1, 10, ALICE, "alice", "192.0.2.1"),
            introduce(1, 11, BOB, "bob", "192.0.2.2"),
            join(1, 12, BOB, "#c", None),
            join(1, 14, ALICE, "#c", None),
            chan_mode(
                1,
                15,
                BOB,
                "#c",
                vec![
                    flag(ChanFlag::Moderated),
                    flag(ChanFlag::RegOnly),
                    ModeChange::Key(Some("k".into())),
                ],
            ),
        ],
    );
    let opmode = |wall, chan: &str| {
        ev(
            1,
            wall,
            ALICE,
            Payload::OperMode {
                session: ALICE,
                channel: chan.into(),
                changes: vec![
                    ModeChange::Op {
                        target: ALICE,
                        on: true,
                    },
                    flag(ChanFlag::Secret),
                ],
            },
        )
    };
    let clear = |wall, chan: &str| {
        ev(
            1,
            wall,
            ALICE,
            Payload::ClearMode {
                session: ALICE,
                channel: chan.into(),
                modes: "omrkx".into(),
            },
        )
    };
    // Not an operator: nothing.
    let none = run(s.clone(), &[opmode(20, "#c"), clear(21, "#c")]);
    assert_eq!(none.channels, s.channels);
    // An operator scoped to server 1: no (channels are network-wide operations).
    let local = run(s.clone(), &[oper(1, 19, ALICE, false), opmode(20, "#c")]);
    assert!(!local.channels["#c"].modes.secret);
    // A global operator: OPMODE and CLEARMODE on `#c`.
    let global = run(s, &[oper(1, 19, ALICE, true), opmode(20, "#c")]);
    let c = &global.channels["#c"];
    assert!(c.modes.secret && c.members[&ALICE].op);
    let global = run(global, &[clear(21, "#c")]);
    let c = &global.channels["#c"];
    assert!(
        !c.members[&ALICE].op && !c.members[&BOB].op,
        "o cleared from everyone"
    );
    assert!(!c.modes.moderated && !c.modes.reg_only && c.modes.key.is_none());
    assert!(c.modes.secret, "s was not named");
}

// ---- Joins: +r, +Z, +D; no & channels ----

/// `m_join.c` 214-228: `+r` without an account is 477, `+Z` without TLS is 469 (`ERR_TLSONLYCHAN`, `s_err.c` 973),
/// in IRCu's order (+i, +l, +r, ban, +k, +Z); an invite bypasses them all.
#[test]
fn can_join_checks_in_ircu_order() {
    let settings = ircu3_core::netconfig::NetSettings::default();
    let user = plain_user("joe");
    let mut c = channel_with_bans(&["*!*@real.example"]);
    c.modes = ChannelModes {
        invite_only: true,
        reg_only: true,
        tls_only: true,
        key: Some("k".into()),
        limit: Some(1),
        ..ChannelModes::default()
    };
    c.members.insert(BOB, Membership::default());
    let check = |c: &Channel, u: &User| rules::can_join(c, u, None, false, &settings, false);
    assert_eq!(check(&c, &user), Err(JoinRefusal::InviteOnly));
    c.modes.invite_only = false;
    assert_eq!(check(&c, &user), Err(JoinRefusal::Full));
    c.modes.limit = None;
    assert_eq!(check(&c, &user), Err(JoinRefusal::NeedReggedNick));
    let mut acct = user.clone();
    acct.account = Some("joe".into());
    assert_eq!(check(&c, &acct), Err(JoinRefusal::Banned));
    c.bans.clear();
    assert_eq!(check(&c, &acct), Err(JoinRefusal::BadKey));
    assert_eq!(
        rules::can_join(&c, &acct, Some("k"), false, &settings, false),
        Err(JoinRefusal::TlsOnly)
    );
    acct.umodes.tls = true;
    assert_eq!(
        rules::can_join(&c, &acct, Some("k"), false, &settings, false),
        Ok(())
    );
    assert_eq!(
        rules::can_join(&c, &user, None, true, &settings, false),
        Ok(()),
        "invited"
    );
    let numerics: Vec<u16> = [
        JoinRefusal::InviteOnly,
        JoinRefusal::Full,
        JoinRefusal::NeedReggedNick,
        JoinRefusal::Banned,
        JoinRefusal::BadKey,
        JoinRefusal::TlsOnly,
    ]
    .iter()
    .map(|r| r.numeric())
    .collect();
    assert_eq!(numerics, [473, 471, 477, 474, 475, 469]);
}

#[test]
fn joins_follow_plus_r_plus_z_plus_d() {
    let mut tls_carol = introduce(2, 12, CAROL, "carol", "192.0.2.3");
    if let Payload::UserIntroduce { tls, account, .. } = &mut tls_carol.payload {
        *tls = true;
        *account = Some("carol".into());
    }
    let s = run(
        State::new(),
        &[
            introduce(1, 10, ALICE, "alice", "192.0.2.1"),
            introduce(1, 11, BOB, "bob", "192.0.2.2"),
            tls_carol,
            join(1, 13, ALICE, "#c", None),
            chan_mode(1, 14, ALICE, "#c", vec![flag(ChanFlag::RegOnly)]),
            join(1, 15, BOB, "#c", None),
            join(2, 16, CAROL, "#c", None),
        ],
    );
    assert!(!s.channels["#c"].members.contains_key(&BOB), "+r: 477");
    assert!(s.channels["#c"].members.contains_key(&CAROL));
    let s = run(
        s,
        &[
            chan_mode(1, 17, ALICE, "#z", vec![]),
            join(1, 18, ALICE, "#z", None),
            chan_mode(
                1,
                19,
                ALICE,
                "#z",
                vec![flag(ChanFlag::TlsOnly), flag(ChanFlag::DelJoins)],
            ),
            join(1, 20, BOB, "#z", None),
            join(2, 21, CAROL, "#z", None),
        ],
    );
    let z = &s.channels["#z"];
    assert!(!z.members.contains_key(&BOB), "+Z: 469");
    assert!(
        z.members[&CAROL].delayed,
        "+D: the join is delayed (channel.c 3705)"
    );
    assert!(!z.members[&ALICE].delayed);
    // Voice reveals; so does ChannelReveal.
    let s2 = run(
        s.clone(),
        &[chan_mode(
            1,
            22,
            ALICE,
            "#z",
            vec![ModeChange::Voice {
                target: CAROL,
                on: true,
            }],
        )],
    );
    assert!(!s2.channels["#z"].members[&CAROL].delayed);
    let s3 = run(
        s,
        &[ev(
            2,
            22,
            CAROL,
            Payload::ChannelReveal {
                session: CAROL,
                channel: "#z".into(),
            },
        )],
    );
    assert!(!s3.channels["#z"].members[&CAROL].delayed);
    // `&` channels do not exist: a JOIN of `&mine` creates nothing (ircu2 `m_join.c`
    // 178-181 with `FEAT_LOCAL_CHANNELS` off).
    let s4 = run(s3.clone(), &[join(1, 23, ALICE, "&mine", None)]);
    assert_eq!(s4.channels, s3.channels);
    assert!(
        s4.users[&ALICE]
            .channels
            .iter()
            .all(|k| !k.starts_with('&'))
    );
}

/// Has no `&` (server-local) channels: the name is invalid and a JOIN creates
/// nothing (ircu2 `m_join.c` 178-181 with `FEAT_LOCAL_CHANNELS` off).
#[test]
fn no_local_channels() {
    assert!(!rules::valid_channel_name("&x"));
    let s = run(
        State::new(),
        &[
            introduce(1, 10, ALICE, "alice", "192.0.2.1"),
            join(1, 11, ALICE, "&x", None),
            join(1, 12, ALICE, "#y", None),
        ],
    );
    assert_eq!(s.channels.keys().collect::<Vec<_>>(), vec!["#y"]);
    assert_eq!(
        s.users[&ALICE].channels.iter().collect::<Vec<_>>(),
        vec!["#y"]
    );
}

// ---- find_ban, sending ----

/// ircu2 `channel.c` `find_ban` 446-506: `nick!user` must match, then the host part against the displayed host, the
/// IP as an IP mask, the IP as text, and with an account the other host (real when hidden, else
/// `<account>.<HIDDEN_HOST>`).
#[test]
fn is_banned_v2_follows_find_ban() {
    let settings = ircu3_core::netconfig::NetSettings::default();
    let plain = plain_user("Joe");
    let mut acct = plain.clone();
    acct.account = Some("joeacct".into());
    let mut hidden = acct.clone();
    hidden.umodes.hidden_host = true;
    let mut v6user = plain.clone();
    v6user.ip = "2001:db8::5".into();
    // (ban, plain, with account, hidden (+x and account), IPv6 user)
    let table: &[(&str, bool, bool, bool, bool)] = &[
        ("*!*@real.example", true, true, true, true),
        ("joe!id@*", true, true, true, true),
        ("bob!*@*", false, false, false, false),
        ("*!*@192.0.2.10", true, true, true, false),
        ("*!*@192.0.2.0/24", true, true, true, false),
        ("*!*@192.0.*", true, true, true, false),
        ("*!*@10.0.0.0/8", false, false, false, false),
        ("*!*@2001:db8::/32", false, false, false, true),
        ("*!*@2001:db8::5", false, false, false, true),
        ("*!*@joeacct.users.undernet.org", false, true, true, false),
        ("*!*@*.users.undernet.org", false, true, true, false),
        ("*!*@*.example", true, true, true, true),
        ("no-at-sign", false, false, false, false),
        ("*!other@*", false, false, false, false),
    ];
    for (mask, p, a, h, v) in table {
        let c = channel_with_bans(&[mask]);
        for (who, user, want) in [
            ("plain", &plain, p),
            ("account", &acct, a),
            ("hidden", &hidden, h),
            ("v6", &v6user, v),
        ] {
            assert_eq!(
                rules::is_banned_v2(&c, user, &settings, false),
                *want,
                "{mask} {who}"
            );
        }
    }
    assert_eq!(
        rules::displayed_host(&hidden, &settings),
        "joeacct.users.undernet.org"
    );
    assert_eq!(rules::displayed_host(&acct, &settings), "real.example");
    let mut no_acct_x = plain.clone();
    no_acct_x.umodes.hidden_host = true;
    assert_eq!(
        rules::displayed_host(&no_acct_x, &settings),
        "real.example",
        "+x without account"
    );
    // An except (when enabled) lifts the ban.
    let mut c = channel_with_bans(&["*!*@*"]);
    c.excepts = channel_with_bans(&["*!*@192.0.2.0/24"]).bans;
    assert!(!rules::is_banned_v2(&c, &plain, &settings, true));
    assert!(rules::is_banned_v2(&c, &plain, &settings, false));
}

/// ircu2 `member_can_send_to_channel` 774-821 and `client_can_send_to_channel` 837-864.
#[test]
fn can_send_follows_plus_m_plus_capital_m_plus_r_plus_z() {
    let settings = ircu3_core::netconfig::NetSettings::default();
    let plain = plain_user("joe");
    let mut acct = plain.clone();
    acct.account = Some("joe".into());
    let mut tls = acct.clone();
    tls.umodes.tls = true;
    let modes = |f: fn(&mut ChannelModes)| {
        let mut c = channel_with_bans(&[]);
        f(&mut c.modes);
        c
    };
    let voice = Membership {
        voice: true,
        ..Membership::default()
    };
    let member = Membership::default();
    // (channel, member plain, member account, member tls+account, voiced plain)
    let table: Vec<(&str, Channel, [bool; 4])> = vec![
        ("open", modes(|_| {}), [true, true, true, true]),
        (
            "+m",
            modes(|m| m.moderated = true),
            [false, false, false, true],
        ),
        (
            "+M",
            modes(|m| m.moderate_noreg = true),
            [false, true, true, true],
        ),
        (
            "+r",
            modes(|m| m.reg_only = true),
            [false, true, true, true],
        ),
        (
            "+Z",
            modes(|m| m.tls_only = true),
            [false, false, true, true],
        ),
        (
            "+c +C",
            modes(|m| {
                m.no_colour = true;
                m.no_ctcp = true
            }),
            [true, true, true, true],
        ),
    ];
    for (name, c, want) in &table {
        let got = [
            rules::member_can_send(c, member, &plain, &settings, false),
            rules::member_can_send(c, member, &acct, &settings, false),
            rules::member_can_send(c, member, &tls, &settings, false),
            rules::member_can_send(c, voice, &plain, &settings, false),
        ];
        assert_eq!(&got, want, "{name}");
    }
    // A non-member: +n and +m refuse, +Z without TLS, +r/+M without an account.
    let outside = |c: &Channel, u: &User| rules::client_can_send(c, ALICE, u, &settings, false);
    assert!(outside(&modes(|_| {}), &plain));
    assert!(!outside(&modes(|m| m.no_external = true), &tls));
    assert!(!outside(&modes(|m| m.moderated = true), &tls));
    assert!(!outside(&modes(|m| m.tls_only = true), &acct));
    assert!(outside(&modes(|m| m.tls_only = true), &tls));
    assert!(!outside(&modes(|m| m.moderate_noreg = true), &plain));
    assert!(outside(&modes(|m| m.reg_only = true), &acct));
    assert!(!outside(&channel_with_bans(&["*!*@real.example"]), &tls));
}

/// ircu2 `ircd_relay.c` 115-131: `+c` refuses `^C` and ESC, `+C` any `^A` except a leading `^AACTION `.
#[test]
fn plus_c_and_plus_capital_c_filter_text() {
    let mut c = channel_with_bans(&[]);
    assert!(rules::channel_text_allowed(&c, "\x034red\x01"));
    c.modes.no_colour = true;
    assert!(!rules::channel_text_allowed(&c, "\x034red"));
    assert!(!rules::channel_text_allowed(&c, "\x1b[1m"));
    assert!(rules::channel_text_allowed(&c, "\x02bold\x02"));
    c.modes.no_colour = false;
    c.modes.no_ctcp = true;
    assert!(!rules::channel_text_allowed(&c, "\x01VERSION\x01"));
    assert!(rules::channel_text_allowed(&c, "\x01ACTION waves\x01"));
    assert!(rules::channel_text_allowed(&c, "\x01action waves\x01"));
    assert!(!rules::channel_text_allowed(&c, "hi \x01ACTION x\x01"));
    assert!(rules::channel_text_allowed(&c, "plain"));
}

// ---- G-lines and jupes ----

/// `gline.c` `gline_add`/`make_gline`: `#`/`&` is BADCHAN, `$R` realname, else `user@host` (bare host = `*@host`)
/// whose host may be an IP mask; other `$` forms refused.
#[test]
fn make_gline_parses_ircu_masks() {
    let g = |m: &str| rules::make_gline(m, "r", 10, 0, true, "op", Stamp::ZERO);
    let ug = g("~bad@*.example").expect("user@host");
    assert_eq!(
        (ug.user.as_str(), ug.host.as_deref(), ug.addr),
        ("~bad", Some("*.example"), None)
    );
    assert_eq!(ug.key(), "^bad@*.example");
    let ip = g("*@192.0.2.0/24").expect("ip");
    assert_eq!(ip.addr.map(|a| a.bits), Some(120));
    let bare = g("host.example").expect("bare host");
    assert_eq!(
        (bare.user.as_str(), bare.host.as_deref()),
        ("*", Some("host.example"))
    );
    let bc = g("#warez*").expect("badchan");
    assert!(bc.badchan && bc.host.is_none());
    let rn = g("$Rspam*bot").expect("realname");
    assert!(rn.realname && rn.host.is_none());
    assert!(g("$Xwhat").is_none());
    assert!(g("").is_none());
    // `canon_userhost` splits at the first `@`: the rest, `@`s included, is the host.
    let two = g("a@b@c").expect("user@host");
    assert_eq!((two.user.as_str(), two.host.as_deref()), ("a", Some("b@c")));
}

#[test]
fn gline_matching_and_activity() {
    let user = plain_user("joe");
    let g = |m: &str| rules::make_gline(m, "r", 1000, 0, true, "op", Stamp::ZERO).expect("mask");
    let table: &[(&str, bool)] = &[
        ("id@real.example", true),
        ("*@*.example", true),
        ("other@real.example", false),
        ("*@192.0.2.0/24", true),
        ("*@192.0.3.0/24", false),
        ("id@192.0.2.10", true),
        ("$Rreal*", true),
        ("$Rother", false),
        ("#chan", false),
    ];
    for (mask, want) in table {
        assert_eq!(rules::gline_matches(&g(mask), &user), *want, "{mask}");
    }
    assert!(rules::gline_matches_channel(&g("#war*"), "#WAREZ"));
    assert!(!rules::gline_matches_channel(&g("*@*"), "#warez"));
    // Active until `expire`; kept until `lifetime` (0: none).
    let mut gl = g("*@*");
    assert!(rules::gline_active(&gl, 999));
    assert!(!rules::gline_active(&gl, 1000));
    gl.active = false;
    assert!(!rules::gline_active(&gl, 0));
    gl.active = true;
    gl.lifetime_ms = 500;
    assert!(!rules::gline_active(&gl, 600) && !rules::gline_alive(&gl, 600));
    assert!(rules::gline_alive(&gl, 499));
}

/// `GlineSet` needs `GLINE` (`BADCHAN` for a channel mask) and, while active, removes every user it matches
/// (`do_gline`, operators included); a matching user is not introduced; a BADCHAN keeps non-operators out of
/// matching channels (`m_join.c` 170-175).
#[test]
fn gline_set_enforces_and_badchan_blocks_joins() {
    let base = run(
        State::new(),
        &[
            introduce(1, 10, ALICE, "alice", "192.0.2.1"),
            introduce(1, 11, BOB, "bob", "192.0.2.2"),
            introduce(2, 12, CAROL, "carol", "198.51.100.7"),
        ],
    );
    let gline = |wall, mask: &str, active| {
        ev(
            1,
            wall,
            ALICE,
            Payload::GlineSet {
                session: ALICE,
                mask: mask.into(),
                reason: "spam".into(),
                expire_ms: 10_000,
                lifetime_ms: 20_000,
                active: Some(active),
            },
        )
    };
    // Without the privilege: nothing.
    let s = run(base.clone(), &[gline(20, "*@198.51.100.0/24", true)]);
    assert!(s.glines.is_empty() && s.users.contains_key(&CAROL));
    // A local operator lacks GLINE (client.c 223-231).
    let s = run(
        base.clone(),
        &[
            oper(1, 19, ALICE, false),
            gline(20, "*@198.51.100.0/24", true),
        ],
    );
    assert!(s.glines.is_empty());
    // A global operator: stored, enforced.
    let s = run(
        base.clone(),
        &[
            oper(1, 19, ALICE, true),
            gline(20, "*@198.51.100.0/24", true),
        ],
    );
    assert!(!s.users.contains_key(&CAROL), "G-lined");
    assert!(s.users.contains_key(&BOB));
    let g = &s.glines["*@198.51.100.0/24"];
    assert_eq!((g.lastmod, g.set_by.as_str()), (stamp(1, 20), "alice"));
    // Reintroduced while active: refused; after expiry: accepted.
    let again = run(
        s.clone(),
        &[introduce(2, 30, CAROL, "carol", "198.51.100.7")],
    );
    assert!(!again.users.contains_key(&CAROL));
    let later = run(
        s.clone(),
        &[introduce(2, 10_000, CAROL, "carol", "198.51.100.7")],
    );
    assert!(later.users.contains_key(&CAROL));
    // Inactive: stored, nobody removed. Realname G-lines match the realname.
    let s2 = run(
        base.clone(),
        &[oper(1, 19, ALICE, true), gline(20, "*@*", false)],
    );
    assert_eq!(s2.users.len(), 3);
    let s3 = run(
        base.clone(),
        &[oper(1, 19, ALICE, true), gline(20, "$Rbob*", true)],
    );
    assert!(!s3.users.contains_key(&BOB) && s3.users.contains_key(&CAROL));
    // BADCHAN needs BADCHAN, which IRCu's global defaults lack (client.c 154-160).
    let s4 = run(
        base.clone(),
        &[oper(1, 19, ALICE, true), gline(20, "#warez*", true)],
    );
    assert!(s4.glines.is_empty());
    // The default `admin` class holds BADCHAN.
    let s5 = run(
        base,
        &[
            user_mode(
                1,
                19,
                ALICE,
                vec![UserModeChange::Oper {
                    grant: ircu3_core::oper::OperGrant::Service {
                        class: "admin".into(),
                        scope: None,
                    },
                }],
            ),
            gline(20, "#warez*", true),
            join(1, 21, BOB, "#WarezDump", None),
            join(1, 22, ALICE, "#warez", None),
        ],
    );
    assert!(s5.glines["#warez*"].badchan);
    assert!(
        !s5.channels.contains_key("#warezdump"),
        "non-operator kept out"
    );
    assert!(s5.channels.contains_key("#warez"), "operators pass");
}

#[test]
fn jupe_set_needs_jupe_and_spares_members() {
    let mut base = State::new();
    base.network = Some(test_network());
    let base = run(
        base,
        &[
            introduce(1, 10, ALICE, "alice", "192.0.2.1"),
            oper(1, 11, ALICE, true),
        ],
    );
    let jupe = |wall, server: &str| {
        ev(
            1,
            wall,
            ALICE,
            Payload::JupeSet {
                session: ALICE,
                server: server.into(),
                reason: "gone".into(),
                expire_ms: 5000,
                active: true,
            },
        )
    };
    let s = run(base.clone(), &[jupe(20, "Old.Example"), jupe(21, "s2")]);
    assert_eq!(
        s.jupes.keys().cloned().collect::<Vec<_>>(),
        vec!["old.example".to_string()]
    );
    assert_eq!(s.jupes["old.example"].lastmod, stamp(1, 20));
    let local = run(base, &[oper(1, 12, ALICE, false), jupe(20, "old.example")]);
    assert!(local.jupes.is_empty(), "a local operator lacks JUPE");
}

/// Ban list limits: IRCu's limit of 100 is only the issuing server's check of a local
/// user (ircu2 `channel.c` 3076-3079: `MyUser` and not `OPMODE`), so a server-checked `ChannelMode` or an `OPMODE`
/// beyond 100 applies, up to the mesh's hard ceiling of 1024 (`LIST_CEILING`) for every source; the 1025th is
/// refused.
#[test]
fn list_caps() {
    let bans = |from: usize, to: usize| -> Vec<ModeChange> {
        (from..to)
            .map(|i| ModeChange::Ban {
                mask: format!("*!*@{i}.ban.example"),
                on: true,
            })
            .collect()
    };
    let opmode = |wall, changes| {
        ev(
            1,
            wall,
            ALICE,
            Payload::OperMode {
                session: ALICE,
                channel: "#c".into(),
                changes,
            },
        )
    };
    let setup = |s: State| {
        run(
            s,
            &[
                introduce(1, 10, ALICE, "alice", "192.0.2.1"),
                introduce(1, 11, BOB, "bob", "192.0.2.2"),
                join(1, 12, BOB, "#c", None),
                oper(1, 13, ALICE, true),
            ],
        )
    };
    // OPMODE and a member's MODE beyond 100 apply.
    let s = run(setup(State::new()), &[opmode(20, bans(0, 150))]);
    assert_eq!(s.channels["#c"].bans.len(), 150);
    let s = run(
        setup(State::new()),
        &[chan_mode(1, 20, BOB, "#c", bans(0, 150))],
    );
    assert_eq!(s.channels["#c"].bans.len(), 150);
    // The ceiling: 1024 kept, the 1025th refused, from any source; a removal makes room again.
    let s = run(
        setup(State::new()),
        &[
            opmode(20, bans(0, 1000)),
            chan_mode(1, 21, BOB, "#c", bans(1000, 1024)),
        ],
    );
    assert_eq!(s.channels["#c"].bans.len(), rules::LIST_CEILING);
    let full = run(
        s.clone(),
        &[
            opmode(22, bans(1024, 1025)),
            chan_mode(1, 23, BOB, "#c", bans(1025, 1026)),
        ],
    );
    assert_eq!(full.channels, s.channels, "the 1025th ban is refused");
    let freed = run(
        s,
        &[chan_mode(
            1,
            22,
            BOB,
            "#c",
            vec![
                ModeChange::Ban {
                    mask: "*!*@0.ban.example".into(),
                    on: false,
                },
                ModeChange::Ban {
                    mask: "*!*@1024.ban.example".into(),
                    on: true,
                },
            ],
        )],
    );
    assert_eq!(freed.channels["#c"].bans.len(), rules::LIST_CEILING);
    assert!(
        freed.channels["#c"]
            .bans
            .contains_key("*!*@1024.ban.example")
    );
}

// ---- Properties ----

const SESSIONS: [SessionId; 3] = [ALICE, BOB, CAROL];

fn arb_session() -> impl Strategy<Value = SessionId> {
    prop::sample::select(SESSIONS.to_vec())
}

fn arb_user_mode_change() -> impl Strategy<Value = UserModeChange> {
    prop_oneof![
        any::<bool>().prop_map(|on| UserModeChange::Invisible { on }),
        (any::<bool>(), 1u32..4).prop_map(|(global, server)| {
            let grant = if global {
                OperGrant::Service {
                    class: "oper".into(),
                    scope: None,
                }
            } else {
                scoped(server)
            };
            UserModeChange::Oper { grant }
        }),
        Just(UserModeChange::Deoper),
        any::<bool>().prop_map(|on| UserModeChange::Wallops { on }),
        any::<bool>().prop_map(|on| UserModeChange::HiddenHost { on }),
        any::<bool>().prop_map(|on| UserModeChange::ChServ { on }),
        any::<bool>().prop_map(|on| UserModeChange::Deaf { on }),
    ]
}

fn arb_flag() -> impl Strategy<Value = ChanFlag> {
    prop::sample::select(vec![
        ChanFlag::InviteOnly,
        ChanFlag::Moderated,
        ChanFlag::RegOnly,
        ChanFlag::DelJoins,
        ChanFlag::TlsOnly,
        ChanFlag::ModerateNoReg,
        ChanFlag::NoColour,
    ])
}

fn arb_mode_change() -> impl Strategy<Value = ModeChange> {
    prop_oneof![
        (arb_flag(), any::<bool>()).prop_map(|(flag, on)| ModeChange::Flag { flag, on }),
        (arb_session(), any::<bool>()).prop_map(|(target, on)| ModeChange::Op { target, on }),
        (arb_session(), any::<bool>()).prop_map(|(target, on)| ModeChange::Voice { target, on }),
        prop::option::of("[a-c]").prop_map(ModeChange::Key),
        (
            prop::sample::select(vec!["*!*@*", "*!*@192.0.2.0/24", "a*!*@*"]),
            any::<bool>()
        )
            .prop_map(|(m, on)| ModeChange::Ban { mask: m.into(), on }),
    ]
}

fn arb_channel() -> impl Strategy<Value = String> {
    prop::sample::select(vec!["#a", "#b", "&l", "#warez"]).prop_map(str::to_owned)
}

/// Payloads over three sessions and a few channels, the parity ones often, so they meet real users and channels.
fn arb_payload() -> impl Strategy<Value = Payload> {
    prop_oneof![
        3 => (arb_session(), prop::sample::select(vec!["192.0.2.1", "2001:db8::1", "", "x"]), any::<bool>(), prop::option::of(Just("acct".to_string())))
            .prop_map(|(session, ip, tls, account)| Payload::UserIntroduce {
                account_id: 0,
                account_flags: 0,
                session,
                nick: format!("n{:x}", session.0),
                ident: "i".into(),
                host: "h.example".into(),
                ip: ip.into(),
                realname: "r".into(),
                account,
                umodes: UserModes { hidden_host: tls, ..UserModes::default() },
                tls,
                invisible: false,
            }),
        2 => (arb_session(), arb_channel(), prop::option::of("[a-c]")).prop_map(|(session, channel, key)| Payload::ChannelJoin { session, channel, key }),
        2 => (arb_session(), prop::collection::vec(arb_user_mode_change(), 0..3)).prop_map(|(session, changes)| Payload::UserMode { session, changes }),
        2 => (arb_session(), arb_channel(), prop::collection::vec(arb_mode_change(), 0..3)).prop_map(|(session, channel, changes)| Payload::ChannelMode { session, channel, changes }),
        1 => (arb_session(), arb_channel(), prop::collection::vec(arb_mode_change(), 0..3)).prop_map(|(session, channel, changes)| Payload::OperMode { session, channel, changes }),
        1 => (arb_session(), arb_channel(), "[ovpsmikblrDcCuMZx]{0,4}").prop_map(|(session, channel, modes)| Payload::ClearMode { session, channel, modes }),
        1 => (arb_session(), arb_session()).prop_map(|(session, target)| Payload::UserKill { session, target, reason: "k".into() }),
        1 => (arb_session(), prop::sample::select(vec!["*@*", "*@192.0.2.0/24", "#war*", "$Rr", "$X", "", "i@h.example"]), 0u64..3000, 0u64..3000, any::<Option<bool>>())
            .prop_map(|(session, mask, expire_ms, lifetime_ms, active)| Payload::GlineSet { session, mask: mask.into(), reason: "g".into(), expire_ms, lifetime_ms, active }),
        1 => (arb_session(), prop::sample::select(vec!["s1", "j.example", ""])).prop_map(|(session, server)| Payload::JupeSet { session, server: server.into(), reason: "j".into(), expire_ms: 100, active: true }),
        1 => (arb_session(), arb_channel()).prop_map(|(session, channel)| Payload::ChannelReveal { session, channel }),
        1 => (arb_session(), prop::collection::vec(("[a-c*!@]{0,4}", any::<bool>()).prop_map(|(mask, on)| SilenceChange { mask, on }), 0..4)).prop_map(|(session, changes)| Payload::UserSilence { session, changes }),
        1 => (arb_session(), prop::sample::select(vec!["acct", "other", ""]), 0u64..3, prop::option::of(0u64..3)).prop_map(|(session, account, id, flags)| Payload::UserAccount { session, account: account.into(), id, flags }),
        1 => arb_session().prop_map(|session| Payload::UserQuit { session, reason: "q".into() }),
    ]
}

fn arb_event() -> impl Strategy<Value = Event> {
    (1u32..4, 0u64..3000, arb_payload()).prop_map(|(server, wall, payload)| {
        let session = match &payload {
            Payload::UserIntroduce { session, .. }
            | Payload::ChannelJoin { session, .. }
            | Payload::UserMode { session, .. }
            | Payload::ChannelMode { session, .. }
            | Payload::OperMode { session, .. }
            | Payload::ClearMode { session, .. }
            | Payload::UserKill { session, .. }
            | Payload::GlineSet { session, .. }
            | Payload::JupeSet { session, .. }
            | Payload::ChannelReveal { session, .. }
            | Payload::UserSilence { session, .. }
            | Payload::UserAccount { session, .. }
            | Payload::UserQuit { session, .. } => *session,
            _ => ALICE,
        };
        ev(server, wall, session, payload)
    })
}

/// The invariants apply keeps for every state it reaches.
fn consistent(s: &State) -> Result<(), String> {
    if s.nicks.len() != s.users.len() {
        return Err("nick index".into());
    }
    for (key, c) in &s.channels {
        if c.members.is_empty() {
            return Err(format!("{key} empty"));
        }
        for sid in c.members.keys() {
            if !s.users.get(sid).is_some_and(|u| u.channels.contains(key)) {
                return Err(format!("{key} member mirror"));
            }
        }
        if key.starts_with('&') {
            return Err(format!("{key}: no `&` channels"));
        }
    }
    for u in s.users.values() {
        if u.silence.len() > rules::MAX_SILENCE {
            return Err("silence".into());
        }
        if let Some(op) = &u.oper
            && !(op.is_well_formed() && rules::oper_class_exists(s, op.class()))
        {
            return Err("oper grant of no class".into());
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Apply never panics with the parity payloads and keeps its invariants.
    #[test]
    fn apply_never_panics_with_parity_payloads(
        events in prop::collection::vec(arb_event(), 0..48),
    ) {
        let mut s = State::new();
        for e in &events {
            apply(&mut s, e);
            if let Err(why) = consistent(&s) {
                prop_assert!(false, "{why} after {:?}", e.payload);
            }
        }
    }


}
