//! IRCu parity in the node: the parity inject ops, checked against the current state as apply checks them; accepted
//! ops apply on every node of a 3-hub mesh.

use ircu3_core::event::{ModeChange, Payload, SilenceChange, UserModeChange};
use ircu3_core::netconfig::{self, NetConfig};
use ircu3_core::oper::{OperGrant, OperScope};
use ircu3_core::state::UserModes;

use super::hydra::{hinject, refused};
use super::*;
use crate::node::ParityRefusal;

const SECRET: [u8; 32] = [7; 32];

/// Every node pins `SECRET`.
fn pinned(c: &mut NodeConfig) {
    c.admin_key = Some(netconfig::public_key(&SECRET));
}

/// hub1-hub3 fully meshed, Ready, and `network(3)` (edited by `edit`) applied as signed config 1.
pub(super) fn mesh_with(edit: impl FnOnce(&mut NetConfig)) -> Mesh {
    let mut m = Mesh::new_with(3, &[(0, 1), (1, 2), (0, 2)], pinned);
    m.run();
    let mut ms = 500;
    while ms <= 3_000 {
        m.tick_all(ms);
        ms += 500;
    }
    let mut config = network(3).to_net_config(1, netconfig::public_key(&SECRET));
    edit(&mut config);
    let out = m.nodes[0].handle(
        t(3_100),
        Input::ProposeNetworkConfig {
            request: RequestId(900),
            signature: config.sign(&SECRET),
            config,
            expect_head: None,
        },
    );
    m.absorb(0, out);
    m.run();
    for (i, n) in m.nodes.iter().enumerate() {
        assert!(n.state().network.is_some(), "node {i}");
    }
    m
}

/// [`mesh_with`] with the client OPMODE feature on (`features.opmode`).
pub(super) fn parity_mesh() -> Mesh {
    mesh_with(|c| c.features.opmode = true)
}

fn introduce(s: u8, nick: &str) -> InjectOp {
    InjectOp::Introduce {
        account_id: 0,
        account_flags: 0,
        tls_fingerprint: None,
        session: sid(s),
        nick: nick.into(),
        ident: "i".into(),
        host: format!("h{s}.example"),
        ip: format!("192.0.2.{s}"),
        realname: "r".into(),
        account: Some("acct".into()),
        umodes: UserModes::default(),
        tls: true,
        invisible: false,
        hydra: None,
    }
}

/// `nick` (sid `s`) introduced on node `at`.
fn add_user(m: &mut Mesh, at: usize, s: u8, nick: &str) {
    let out = hinject(m, at, 100 + u64::from(s), introduce(s, nick));
    assert_eq!(refused(&out), None);
}

fn oper_mode(s: u8, grant: OperGrant) -> InjectOp {
    InjectOp::UserMode {
        session: sid(s),
        changes: vec![UserModeChange::Oper { grant }],
    }
}

/// A services' grant of the default class `oper` (IRCu's global defaults), network-wide.
fn network_grant() -> OperGrant {
    OperGrant::Service {
        class: "oper".into(),
        scope: None,
    }
}

/// An `OPER` grant of class `oper` on node `at`, scoped to it (what a local operator was before operator classes).
fn scoped_grant(m: &Mesh, at: usize) -> OperGrant {
    let me = m.nodes[at].origin().server;
    OperGrant::Oper {
        class: "oper".into(),
        scope: Some(OperScope::Servers(vec![me])),
        entry: "admin".into(),
        node: me,
    }
}

/// Sid `s` on node `at` becomes an operator of class `oper`: network-wide (`global`) or scoped to node `at`.
fn make_oper(m: &mut Mesh, at: usize, s: u8, global: bool) {
    let grant = if global {
        network_grant()
    } else {
        scoped_grant(m, at)
    };
    let out = hinject(m, at, 200 + u64::from(s), oper_mode(s, grant));
    assert_eq!(refused(&out), None);
    for n in &m.nodes {
        assert!(n.state().users[&sid(s)].oper.is_some());
    }
}

fn account(s: u8, name: &str, id: u64, flags: Option<u64>) -> InjectOp {
    InjectOp::Account {
        session: sid(s),
        account: name.into(),
        id,
        flags,
    }
}

fn kill(s: u8, target: u8) -> InjectOp {
    InjectOp::Kill {
        session: sid(s),
        target: sid(target),
        reason: "bye".into(),
    }
}

fn gline(s: u8, mask: &str, lifetime_ms: u64) -> InjectOp {
    InjectOp::Gline {
        session: sid(s),
        mask: mask.into(),
        reason: "spam".into(),
        expire_ms: T0 + 3_600_000,
        lifetime_ms,
        active: Some(true),
    }
}

fn jupe(s: u8, server: &str) -> InjectOp {
    InjectOp::Jupe {
        session: sid(s),
        server: server.into(),
        reason: "juped".into(),
        expire_ms: T0 + 3_600_000,
        active: true,
    }
}

fn opmode(s: u8, channel: &str) -> InjectOp {
    InjectOp::OperMode {
        session: sid(s),
        channel: channel.into(),
        changes: vec![ModeChange::Flag {
            flag: ircu3_core::event::ChanFlag::Moderated,
            on: true,
        }],
    }
}

fn clearmode(s: u8, channel: &str) -> InjectOp {
    InjectOp::ClearMode {
        session: sid(s),
        channel: channel.into(),
        modes: "m".into(),
    }
}

fn join(s: u8, channel: &str) -> InjectOp {
    InjectOp::Join {
        session: sid(s),
        channel: channel.into(),
        key: None,
    }
}

/// A `UserMode` of `+i` alone is not checked as a parity op.
#[test]
fn invisible_alone_is_a_plain_user_mode() {
    let mut m = parity_mesh();
    super::hydra::register(&mut m, 0, 1, "alice", None);
    let out = hinject(
        &mut m,
        0,
        3,
        InjectOp::UserMode {
            session: sid(1),
            changes: vec![UserModeChange::Invisible { on: true }],
        },
    );
    assert_eq!(refused(&out), None);
    assert!(m.nodes[2].state().users[&sid(1)].invisible);
}

#[test]
fn introduce_applies_everywhere_and_is_checked() {
    let mut m = parity_mesh();
    let out = hinject(&mut m, 0, 1, introduce(1, "alice"));
    assert_eq!(refused(&out), None);
    let e = created_event(&out);
    assert!(matches!(e.payload, Payload::UserIntroduce { .. }));
    assert_eq!(e.session.map(|(s, _)| s), Some(sid(1)));
    for n in &m.nodes {
        let u = &n.state().users[&sid(1)];
        assert_eq!((u.ip.as_str(), u.umodes.tls), ("192.0.2.1", true));
        assert_eq!(u.owner, origin(1));
    }
    // The same session again.
    let out = hinject(&mut m, 1, 2, introduce(1, "alice2"));
    assert_eq!(
        refused(&out),
        Some(ParityRefusal::SessionExists.to_string())
    );
    // A user an active G-line matches (by IP).
    make_oper(&mut m, 0, 1, true);
    let out = hinject(&mut m, 0, 3, gline(1, "*@192.0.2.0/24", 0));
    assert_eq!(refused(&out), None);
    for n in &m.nodes {
        assert!(
            !n.state().users.contains_key(&sid(1)),
            "the G-line removes its setter too"
        );
    }
    let out = hinject(&mut m, 1, 4, introduce(5, "eve"));
    assert_eq!(refused(&out), Some(ParityRefusal::Glined.to_string()));
}

#[test]
fn session_ops_need_a_user_of_this_server() {
    let mut m = parity_mesh();
    add_user(&mut m, 0, 1, "alice");
    let ops = || {
        vec![
            account(1, "acct", 0, None),
            InjectOp::Silence {
                session: sid(1),
                changes: vec![],
            },
            InjectOp::Reveal {
                session: sid(1),
                channel: "#c".into(),
            },
            kill(1, 1),
            opmode(1, "#c"),
            clearmode(1, "#c"),
            gline(1, "*@x", 0),
            jupe(1, "j.example"),
            oper_mode(1, network_grant()),
        ]
    };
    for op in ops() {
        let unknown = match op.clone() {
            InjectOp::UserMode { changes, .. } => InjectOp::UserMode {
                session: sid(9),
                changes,
            },
            other => {
                let mut v = serde_json::to_value(other).expect("json");
                v["session"] = serde_json::to_value(sid(9)).expect("json");
                serde_json::from_value(v).expect("op")
            }
        };
        let out = hinject(&mut m, 0, 10, unknown);
        assert_eq!(
            refused(&out),
            Some(ParityRefusal::UnknownSession.to_string()),
            "{op:?}"
        );
        let out = hinject(&mut m, 1, 11, op.clone());
        assert_eq!(
            refused(&out),
            Some(ParityRefusal::NotOwner.to_string()),
            "{op:?} from another server"
        );
    }
}

/// `Address` (`UserAddress`) needs a user of this server and a well-formed host and IP, and applies on every node.
#[test]
fn address_is_an_op_of_the_owner() {
    let addr = |host: &str, ip: &str| InjectOp::Address {
        session: sid(1),
        host: host.into(),
        ip: ip.into(),
    };
    let mut m = mesh_with(|_| {});
    add_user(&mut m, 0, 1, "alice");
    let out = hinject(&mut m, 1, 11, addr("new.example.org", "203.0.113.9"));
    assert_eq!(refused(&out), Some(ParityRefusal::NotOwner.to_string()));
    for (host, ip) in [
        ("", "203.0.113.9"),
        ("a b", "203.0.113.9"),
        ("ok.example", "nope"),
    ] {
        let out = hinject(&mut m, 0, 12, addr(host, ip));
        assert_eq!(
            refused(&out),
            Some(ParityRefusal::InvalidAddress.to_string()),
            "{host:?} {ip:?}"
        );
    }
    let out = hinject(&mut m, 0, 13, addr("new.example.org", "203.0.113.9"));
    assert_eq!(refused(&out), None);
    assert!(matches!(
        created_event(&out).payload,
        Payload::UserAddress { .. }
    ));
    for n in &m.nodes {
        let u = &n.state().users[&sid(1)];
        assert_eq!(
            (u.host.as_str(), u.ip.as_str()),
            ("new.example.org", "203.0.113.9")
        );
    }
}

#[test]
fn reloaded_is_an_event_without_a_session() {
    let mut m = parity_mesh();
    let before = m.nodes[1].state().users.clone();
    let out = hinject(
        &mut m,
        0,
        12,
        InjectOp::Reloaded {
            build: "0.1.0+abc".into(),
            freeze_ms: 7,
        },
    );
    assert_eq!(refused(&out), None);
    let e = created_event(&out);
    assert_eq!(
        e.payload,
        Payload::ServerReloaded {
            build: "0.1.0+abc".into(),
            freeze_ms: 7
        }
    );
    assert_eq!(e.session, None);
    assert_eq!(m.nodes[1].state().users, before);
}

#[test]
fn account_and_silence_apply() {
    let mut m = parity_mesh();
    add_user(&mut m, 0, 1, "alice");
    let out = hinject(&mut m, 0, 1, account(1, "acct", 5, Some(2)));
    assert_eq!(refused(&out), None);
    let out = hinject(
        &mut m,
        0,
        2,
        InjectOp::Silence {
            session: sid(1),
            changes: vec![SilenceChange {
                mask: "*!*@spam".into(),
                on: true,
            }],
        },
    );
    assert_eq!(refused(&out), None);
    for n in &m.nodes {
        let u = &n.state().users[&sid(1)];
        assert_eq!(u.account.as_deref(), Some("acct"));
        assert_eq!(u.account_meta.id, 5);
        assert_eq!(u.account_meta.flags, 2);
        assert_eq!(u.silence, vec!["*!*@spam".to_string()]);
    }
}

#[test]
fn an_account_is_set_once_and_only_its_flags_change() {
    // IRCu's account rules, as ircu2's `ms_account` (`m_account.c` 140-186): no rename, no logout, at most ACCOUNTLEN (12).
    let mut m = parity_mesh();
    let mut op = introduce(1, "alice");
    if let InjectOp::Introduce { account, .. } = &mut op {
        *account = None;
    }
    assert_eq!(refused(&hinject(&mut m, 0, 100, op)), None);
    let out = hinject(&mut m, 0, 1, account(1, "abcdefghijklm", 0, None));
    assert_eq!(
        refused(&out),
        Some(ParityRefusal::InvalidAccount.to_string())
    );
    let out = hinject(&mut m, 0, 2, account(1, "acct", 42, Some(7)));
    assert_eq!(refused(&out), None);
    let out = hinject(&mut m, 0, 3, account(1, "other", 42, Some(1)));
    assert_eq!(refused(&out), Some(ParityRefusal::AccountSet.to_string()));
    let out = hinject(&mut m, 0, 4, account(1, "acct", 43, Some(1)));
    assert_eq!(
        refused(&out),
        Some(ParityRefusal::AccountIdMismatch.to_string())
    );
    let out = hinject(&mut m, 0, 5, account(1, "acct", 0, Some(3)));
    assert_eq!(refused(&out), None);
    for n in &m.nodes {
        let u = &n.state().users[&sid(1)];
        assert_eq!(u.account.as_deref(), Some("acct"));
        assert_eq!(u.account_meta.id, 42);
        assert_eq!(u.account_meta.flags, 3);
    }
}

/// An introduction carries only an account `UserAccount` would take ([`rules::valid_account`]: 1 to ACCOUNTLEN of
/// IRCu's account characters, ircu2 `m_account.c` 164-169): the node drops any other, with its id and flags, and
/// introduces the user without an account, as the P10 border does with an `N`'s account.
#[test]
fn an_introduction_drops_an_invalid_account() {
    let with_account = |s: u8, name: &str| {
        let mut op = introduce(s, &format!("user{s}"));
        if let InjectOp::Introduce {
            account,
            account_id,
            account_flags,
            ..
        } = &mut op
        {
            *account = Some(name.into());
            *account_id = 5;
            *account_flags = 2;
        }
        op
    };
    let mut m = parity_mesh();
    for (s, name) in [(1, "abcdefghijklm"), (2, "a b"), (3, ""), (4, "acct\u{e9}")] {
        let out = hinject(&mut m, 0, 100 + u64::from(s), with_account(s, name));
        assert_eq!(refused(&out), None, "{name:?}");
        match created_event(&out).payload {
            Payload::UserIntroduce {
                account,
                account_id,
                account_flags,
                ..
            } => assert_eq!(
                (account, account_id, account_flags),
                (None, 0, 0),
                "{name:?}"
            ),
            other => panic!("{other:?}"),
        }
        for n in &m.nodes {
            let u = &n.state().users[&sid(s)];
            assert_eq!(u.account, None, "{name:?}");
            assert_eq!(u.account_meta, Default::default(), "{name:?}");
        }
    }
    // ACCOUNTLEN itself is fine and keeps its id and flags.
    let out = hinject(&mut m, 0, 109, with_account(9, "abcdefghijkl"));
    assert_eq!(refused(&out), None);
    for n in &m.nodes {
        let u = &n.state().users[&sid(9)];
        assert_eq!(u.account.as_deref(), Some("abcdefghijkl"));
        assert_eq!((u.account_meta.id, u.account_meta.flags), (5, 2));
    }
}

#[test]
fn a_hydra_session_keeps_its_account() {
    let mut m = parity_mesh();
    add_user(&mut m, 0, 1, "alice");
    let out = hinject(
        &mut m,
        0,
        1,
        InjectOp::HydraEnable {
            session: sid(1),
            token_hash: [1; 32],
            ip: "192.0.2.1".into(),
        },
    );
    assert_eq!(refused(&out), None);
    let out = hinject(&mut m, 0, 2, account(1, "other", 0, None));
    assert_eq!(refused(&out), Some(ParityRefusal::AccountSet.to_string()));
}

#[test]
fn kill_needs_the_privilege_and_spares_channel_services() {
    let mut m = parity_mesh();
    add_user(&mut m, 0, 1, "oper");
    add_user(&mut m, 0, 2, "local");
    add_user(&mut m, 1, 3, "remote");
    add_user(&mut m, 0, 4, "service");
    // Not an operator.
    let out = hinject(&mut m, 0, 1, kill(1, 2));
    assert_eq!(refused(&out), Some(ParityRefusal::NoPrivilege.to_string()));
    // An operator scoped to this server may kill this server's users only.
    make_oper(&mut m, 0, 1, false);
    let out = hinject(&mut m, 0, 2, kill(1, 3));
    assert_eq!(refused(&out), Some(ParityRefusal::NoPrivilege.to_string()));
    let out = hinject(&mut m, 0, 3, kill(1, 9));
    assert_eq!(
        refused(&out),
        Some(ParityRefusal::UnknownTarget.to_string())
    );
    let out = hinject(&mut m, 0, 4, kill(1, 2));
    assert_eq!(refused(&out), None);
    // A channel service (+k) cannot be killed.
    let out = hinject(
        &mut m,
        0,
        5,
        InjectOp::UserMode {
            session: sid(4),
            changes: vec![UserModeChange::ChServ { on: true }],
        },
    );
    assert_eq!(refused(&out), None);
    make_oper(&mut m, 0, 1, true);
    let out = hinject(&mut m, 0, 6, kill(1, 4));
    assert_eq!(
        refused(&out),
        Some(ParityRefusal::ChannelService.to_string())
    );
    // A global operator kills a remote user.
    let out = hinject(&mut m, 0, 7, kill(1, 3));
    assert_eq!(refused(&out), None);
    for n in &m.nodes {
        let users = &n.state().users;
        assert!(!users.contains_key(&sid(2)) && !users.contains_key(&sid(3)));
        assert!(users.contains_key(&sid(4)));
    }
}

/// The client OPMODE is an opt-in network feature: off, the node refuses a client's
/// `OperMode` (`FeatureOff`) whatever the privileges; CLEARMODE is not gated.
#[test]
fn opmode_needs_the_network_feature() {
    let mut m = mesh_with(|_| {});
    add_user(&mut m, 0, 1, "oper");
    assert_eq!(refused(&hinject(&mut m, 0, 1, join(1, "#c"))), None);
    make_oper(&mut m, 0, 1, true);
    let out = hinject(&mut m, 0, 2, opmode(1, "#c"));
    assert_eq!(refused(&out), Some(ParityRefusal::FeatureOff.to_string()));
    let out = hinject(&mut m, 0, 3, clearmode(1, "#c"));
    assert_eq!(refused(&out), None);
}

#[test]
fn opmode_and_clearmode_need_the_channel_and_the_privilege() {
    let mut m = parity_mesh();
    add_user(&mut m, 0, 1, "oper");
    add_user(&mut m, 1, 2, "owner");
    assert_eq!(refused(&hinject(&mut m, 1, 1, join(2, "#c"))), None);
    for op in [opmode(1, "#c"), clearmode(1, "#c")] {
        let out = hinject(&mut m, 0, 2, op.clone());
        assert_eq!(
            refused(&out),
            Some(ParityRefusal::NoPrivilege.to_string()),
            "{op:?}"
        );
    }
    // An operator scoped to this server cannot OPMODE a network-wide channel.
    make_oper(&mut m, 0, 1, false);
    let out = hinject(&mut m, 0, 3, opmode(1, "#c"));
    assert_eq!(refused(&out), Some(ParityRefusal::NoPrivilege.to_string()));
    make_oper(&mut m, 0, 1, true);
    let out = hinject(&mut m, 0, 4, opmode(1, "#nowhere"));
    assert_eq!(
        refused(&out),
        Some(ParityRefusal::NoSuchChannel.to_string())
    );
    let out = hinject(&mut m, 0, 5, opmode(1, "#C"));
    assert_eq!(refused(&out), None);
    assert!(m.nodes[2].state().channels["#c"].modes.moderated);
    let out = hinject(&mut m, 0, 6, clearmode(1, "#c"));
    assert_eq!(refused(&out), None);
    for n in &m.nodes {
        assert!(!n.state().channels["#c"].modes.moderated);
    }
}

#[test]
fn gline_and_jupe_are_checked() {
    let mut m = parity_mesh();
    add_user(&mut m, 0, 1, "oper");
    add_user(&mut m, 1, 2, "victim");
    let out = hinject(&mut m, 0, 1, gline(1, "*@x", 0));
    assert_eq!(refused(&out), Some(ParityRefusal::NoPrivilege.to_string()));
    make_oper(&mut m, 0, 1, true);
    let cases = [
        (gline(1, "$X", 0), ParityRefusal::InvalidMask),
        // BADCHAN is not among the global defaults.
        (gline(1, "#bad", 0), ParityRefusal::NoPrivilege),
        // Its lifetime passed.
        (gline(1, "*@x", T0 - 1), ParityRefusal::Expired),
        (jupe(1, ""), ParityRefusal::InvalidServer),
        (jupe(1, "HUB2"), ParityRefusal::MeshMember),
    ];
    for (i, (op, why)) in cases.into_iter().enumerate() {
        let out = hinject(&mut m, 0, 10 + i as u64, op.clone());
        assert_eq!(refused(&out), Some(why.to_string()), "{op:?}");
    }
    let out = hinject(&mut m, 0, 20, gline(1, "*@h2.example", 0));
    assert_eq!(refused(&out), None);
    let out = hinject(&mut m, 0, 21, jupe(1, "juped.example"));
    assert_eq!(refused(&out), None);
    for n in &m.nodes {
        let s = n.state();
        assert!(!s.users.contains_key(&sid(2)), "G-lined");
        assert_eq!(s.glines.len(), 1);
        assert_eq!(s.jupes.len(), 1);
    }
    // An operator scoped to one server cannot JUPE (network-wide).
    add_user(&mut m, 2, 3, "local");
    make_oper(&mut m, 2, 3, false);
    let out = hinject(&mut m, 2, 22, jupe(3, "other.example"));
    assert_eq!(refused(&out), Some(ParityRefusal::NoPrivilege.to_string()));
}

#[test]
fn reveal_needs_a_member() {
    let mut m = parity_mesh();
    add_user(&mut m, 0, 1, "alice");
    add_user(&mut m, 0, 2, "bob");
    let reveal = |s| InjectOp::Reveal {
        session: sid(s),
        channel: "#c".into(),
    };
    let out = hinject(&mut m, 0, 1, reveal(1));
    assert_eq!(
        refused(&out),
        Some(ParityRefusal::NoSuchChannel.to_string())
    );
    assert_eq!(refused(&hinject(&mut m, 0, 2, join(1, "#c"))), None);
    let out = hinject(&mut m, 0, 3, reveal(2));
    assert_eq!(refused(&out), Some(ParityRefusal::NotOnChannel.to_string()));
    let out = hinject(&mut m, 0, 4, reveal(1));
    assert_eq!(refused(&out), None);
    assert!(matches!(
        created_event(&out).payload,
        Payload::ChannelReveal { .. }
    ));
}

#[test]
fn v6_user_modes_are_checked() {
    let mut m = parity_mesh();
    add_user(&mut m, 0, 1, "alice");
    let out = hinject(
        &mut m,
        0,
        1,
        InjectOp::UserMode {
            session: sid(1),
            changes: vec![
                UserModeChange::Wallops { on: true },
                UserModeChange::HiddenHost { on: true },
            ],
        },
    );
    assert_eq!(refused(&out), None);
    for n in &m.nodes {
        let u = &n.state().users[&sid(1)];
        assert!(u.umodes.wallops && u.umodes.hidden_host);
    }
    // The grant is stored as given on every node; an unknown class, or an `OPER` grant naming another server, is
    // refused.
    make_oper(&mut m, 0, 1, false);
    let oper = m.nodes[1].state().users[&sid(1)].oper.clone();
    assert_eq!(oper, Some(scoped_grant(&m, 0)));
    for bad in [
        OperGrant::Service {
            class: "nope".into(),
            scope: None,
        },
        scoped_grant(&m, 1),
    ] {
        let out = hinject(&mut m, 0, 9, oper_mode(1, bad));
        assert_eq!(refused(&out), Some(ParityRefusal::InvalidGrant.to_string()));
    }

    // Without HOST_HIDING `+x` is refused.
    let mut m = mesh_with(|c| c.settings.host_hiding = false);
    add_user(&mut m, 0, 1, "alice");
    let out = hinject(
        &mut m,
        0,
        2,
        InjectOp::UserMode {
            session: sid(1),
            changes: vec![UserModeChange::HiddenHost { on: true }],
        },
    );
    assert_eq!(
        refused(&out),
        Some(ParityRefusal::HostHidingOff.to_string())
    );
}

/// IRCv3 extras are refused while the network config has them off (the opt-in rule): `+B` and
/// `SETNAME`'s `Realname` op. With `features.bot_mode` and `features.setname` on they apply on every node.
#[test]
fn ircv3_extras_follow_the_network_features() {
    let bot = |s: u8| InjectOp::UserMode {
        session: sid(s),
        changes: vec![UserModeChange::Bot { on: true }],
    };
    let realname = |s: u8| InjectOp::Realname {
        session: sid(s),
        realname: "Alice Liddell".into(),
    };
    let mut m = parity_mesh();
    add_user(&mut m, 0, 1, "alice");
    let out = hinject(&mut m, 0, 2, bot(1));
    assert_eq!(refused(&out), Some(ParityRefusal::FeatureOff.to_string()));
    let out = hinject(&mut m, 0, 3, realname(1));
    assert_eq!(refused(&out), Some(ParityRefusal::FeatureOff.to_string()));

    let mut m = mesh_with(|c| {
        c.features.bot_mode = true;
        c.features.setname = true;
    });
    add_user(&mut m, 0, 1, "alice");
    assert_eq!(refused(&hinject(&mut m, 0, 2, bot(1))), None);
    assert_eq!(refused(&hinject(&mut m, 0, 3, realname(1))), None);
    for n in &m.nodes {
        let u = &n.state().users[&sid(1)];
        assert!(u.bot);
        assert_eq!(u.realname, "Alice Liddell");
    }
}

#[test]
fn v6_inject_ops_json_forms() {
    let sid1 = sid(1).to_string();
    let op: InjectOp = serde_json::from_value(serde_json::json!({
        "op": "introduce", "session": sid1, "nick": "n", "ident": "i", "host": "h", "ip": "192.0.2.1",
        "realname": "r"
    }))
    .expect("introduce with defaults");
    assert!(matches!(
        op,
        InjectOp::Introduce {
            account: None,
            tls: false,
            invisible: false,
            ..
        }
    ));
    let op: InjectOp = serde_json::from_value(serde_json::json!({
        "op": "account", "session": sid1, "account": "acct"
    }))
    .expect("account with defaults");
    assert_eq!(op, account(1, "acct", 0, None));
    for (op, name) in [
        (account(1, "acct", 42, Some(7)), "account"),
        (kill(1, 2), "kill"),
        (opmode(1, "#c"), "oper_mode"),
        (clearmode(1, "#c"), "clear_mode"),
        (gline(1, "*@x", 0), "gline"),
        (jupe(1, "j"), "jupe"),
    ] {
        let v = serde_json::to_value(&op).expect("json");
        assert_eq!(v["op"], name);
        assert_eq!(serde_json::from_value::<InjectOp>(v).ok(), Some(op));
    }
}

/// [`mesh_with`] whose nodes advertise rules up to `max` (`allow_unreleased_rules` above the released ones), ticked
/// until every node runs it.
fn mesh_at_rules(max: u16) -> Mesh {
    let mut m = Mesh::new_with(3, &[(0, 1), (1, 2), (0, 2)], |c| {
        pinned(c);
        c.allow_unreleased_rules = max > ircu3_core::rules::SUPPORTED_MAX_RULES;
        c.max_rules_version = max;
    });
    m.run();
    let mut ms = 500;
    while ms <= 3_000 {
        m.tick_all(ms);
        ms += 500;
    }
    let config = network(3).to_net_config(1, netconfig::public_key(&SECRET));
    let out = m.nodes[0].handle(
        t(3_100),
        Input::ProposeNetworkConfig {
            request: RequestId(900),
            signature: config.sign(&SECRET),
            config,
            expect_head: None,
        },
    );
    m.absorb(0, out);
    m.run();
    let mut ms = 3_500;
    while m.nodes.iter().any(|n| n.state().rules_version != max) {
        assert!(ms < 30_000, "rules {max} not activated");
        m.tick_all(ms);
        ms += 500;
    }
    m
}

/// An introduction's certificate fingerprint goes just before it (a `UserTlsFingerprint`) only under rules 2 (and
/// only for a user on TLS);
/// `TlsFingerprint` (`UserTlsFingerprint`) is refused below it, and under it needs a user of this server and a
/// well-formed fingerprint, and applies on every node.
#[test]
fn tls_fingerprints_follow_the_rules_version() {
    let fp = "0f".repeat(32);
    let with_fp = |s: u8, nick: &str, tls: bool| match introduce(s, nick) {
        InjectOp::Introduce {
            session,
            nick,
            ident,
            host,
            ip,
            realname,
            account,
            umodes,
            invisible,
            hydra,
            account_id,
            account_flags,
            ..
        } => InjectOp::Introduce {
            session,
            nick,
            ident,
            host,
            ip,
            realname,
            account,
            umodes,
            tls,
            invisible,
            hydra,
            account_id,
            account_flags,
            tls_fingerprint: Some(fp.clone()),
        },
        _ => unreachable!(),
    };
    let update = |f: Option<String>| InjectOp::TlsFingerprint {
        session: sid(1),
        fingerprint: f,
    };
    // The events created: an introduction with a certificate is the `UserTlsFingerprint`, then the introduction.
    let created = |out: &[Output]| -> Vec<Payload> {
        out.iter()
            .filter_map(|o| match o {
                Output::Created { event, .. } => Some(event.payload.clone()),
                _ => None,
            })
            .collect()
    };
    let carried = |out: &[Output]| match created(out).as_slice() {
        [Payload::UserIntroduce { .. }] => None,
        [
            Payload::UserTlsFingerprint {
                session,
                fingerprint,
            },
            Payload::UserIntroduce { session: s, .. },
        ] if session == s => fingerprint.clone(),
        p => panic!("{p:?}"),
    };

    let mut m = mesh_at_rules(1);
    let out = hinject(&mut m, 0, 101, with_fp(1, "alice", true));
    assert_eq!(carried(&out), None, "rules 1");
    let out = hinject(&mut m, 0, 12, update(Some("1e".repeat(32))));
    assert_eq!(refused(&out), Some(ParityRefusal::Rules(2).to_string()));

    let mut m = mesh_at_rules(2);
    let out = hinject(&mut m, 0, 101, with_fp(1, "alice", true));
    assert_eq!(carried(&out), Some(fp.clone()));
    let out = hinject(&mut m, 0, 102, with_fp(2, "bob", false));
    assert_eq!(carried(&out), None, "not on TLS");
    for n in &m.nodes {
        assert_eq!(n.state().tls_fingerprints.get(&sid(1)), Some(&fp));
    }
    let out = hinject(&mut m, 1, 11, update(Some("1e".repeat(32))));
    assert_eq!(refused(&out), Some(ParityRefusal::NotOwner.to_string()));
    let out = hinject(&mut m, 0, 12, update(Some("1E".repeat(32))));
    assert_eq!(
        refused(&out),
        Some(ParityRefusal::InvalidFingerprint.to_string())
    );
    let out = hinject(&mut m, 0, 13, update(Some("1e".repeat(32))));
    assert_eq!(refused(&out), None);
    for n in &m.nodes {
        assert_eq!(
            n.state().tls_fingerprints.get(&sid(1)),
            Some(&"1e".repeat(32))
        );
    }
    let out = hinject(&mut m, 0, 14, update(None));
    assert_eq!(refused(&out), None);
    for n in &m.nodes {
        assert_eq!(n.state().tls_fingerprints.get(&sid(1)), None);
    }
}
