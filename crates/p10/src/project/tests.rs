use super::*;
use crate::base64::ServerNumeric;
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId};
use ircu3_core::state::{
    AccountMeta, ChannelModes, Gline, Jupe, ListEntry, Membership, Topic, UserModes,
};

pub(crate) fn stamp(ms: u64) -> Stamp {
    Stamp {
        wall_ms: ms,
        ..Stamp::ZERO
    }
}

pub(crate) fn mesh_user(nick: &str, ts_ms: u64) -> User {
    User {
        nick: nick.into(),
        ident: "~ident".into(),
        host: "host.example".into(),
        owner: OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        generation: Generation(0),
        realname: "Real Name".into(),
        account: None,
        away: None,
        channels: BTreeSet::new(),
        invisible: false,
        nick_ts: stamp(ts_ms),
        hydra: None,
        ip: "127.0.0.1".into(),
        umodes: UserModes::default(),
        oper: None,
        silence: Vec::new(),
        resume: None,
        bot: false,
        account_meta: AccountMeta::default(),
        connected_ms: 0,
    }
}

/// Foreign users: sessions at or above 1000 are P10 users `AF` + (session - 1000).
pub(crate) struct ByRange;

impl Foreign for ByRange {
    fn foreign_numeric(&self, session: SessionId, _user: &User) -> Option<ClientNumeric> {
        let v = session.0.checked_sub(1000)?;
        ClientNumeric::new(ServerNumeric::parse("AF")?, u32::try_from(v).ok()?)
    }
}

pub(crate) fn add_member(state: &mut State, chan: &str, s: u64, m: Membership) {
    let key = casefold_rfc1459(chan);
    let c = state
        .channels
        .entry(key.clone())
        .or_insert_with(|| Channel {
            name: chan.into(),
            created: stamp(5_000_000),
            members: BTreeMap::new(),
            modes: ChannelModes::default(),
            topic: None,
            bans: BTreeMap::new(),
            excepts: BTreeMap::new(),
            invites: BTreeSet::new(),
        });
    c.members.insert(SessionId(u128::from(s)), m);
    if let Some(u) = state.users.get_mut(&SessionId(u128::from(s))) {
        u.channels.insert(key);
    }
}

/// A network whose P10 table puts the gateway at `AA` (0): member 1 (a hub) is `AB`, member 2 (a leaf) `AC`, the
/// Hydra server `P]` (1023).
pub(crate) fn p10_network() -> ircu3_core::netconfig::NetConfig {
    use ircu3_core::netconfig::{NetConfig, NetMember, NetRole};
    let member = |id: u32, role: NetRole| NetMember {
        id: ServerId(id),
        name: format!("s{id}"),
        role,
        votes: u16::from(role == NetRole::Hub),
        address: None,
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        client_address: None,
    };
    NetConfig {
        version: 1,
        name: "net".into(),
        admin_key: [0; 32],
        members: vec![
            member(1, NetRole::Hub),
            member(2, NetRole::Leaf),
            member(5, NetRole::Gateway),
        ],
        links: vec![],
        features: Default::default(),
        limits: Default::default(),
        quorum: Default::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: ircu3_core::oper::default_oper_classes(),
        p10: Some(Box::new(ircu3_core::p10::P10Config {
            name: "mesh.example.net".into(),
            numeric: ircu3_core::p10::ServerNumeric(0),
            description: "the mesh".into(),
            gateway: "s5".into(),
            oper_class: "oper".into(),
            uworld: vec![],
            servers: Vec::new(),
            uplinks: vec!["hub.example.net".into()],
            network_features: false,
            network_time: false,
        })),
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    }
}

/// An empty state under [`p10_network`].
pub(crate) fn p10_state() -> State {
    State {
        network: Some(p10_network()),
        ..State::new()
    }
}

/// Inserts mesh user `u` (a session below 1000) with its numnick, or a P10 user (1000 and above, [`ByRange`]).
pub(crate) fn add_user(state: &mut State, sid: u128, u: User) {
    let session = SessionId(sid);
    if sid < 1000 {
        state.numnicks.sync(session, NumnickHome::of(&u));
    }
    state.users.insert(session, u);
}

/// The numnick a mesh user of member `member` gets for session `sid` on an otherwise empty server.
pub(crate) fn numnick(member: u16, sid: u128) -> ClientNumeric {
    let server = ServerNumeric::new(member).expect("server");
    ClientNumeric::new(server, ircu3_core::numnick::first_candidate(SessionId(sid)))
        .expect("numnick")
}

#[test]
fn mesh_users_get_numerics_and_p10_fields() {
    let mut state = p10_state();
    let mut u = mesh_user("Alice", 1_700_000_000_123);
    u.invisible = true;
    u.umodes.hidden_host = true;
    u.account = Some("alice".into());
    u.account_meta = AccountMeta { id: 42, flags: 3 };
    u.ident = "averyverylongident".into();
    u.realname = "r".repeat(80);
    add_user(&mut state, 1, u);
    add_user(&mut state, 2, mesh_user("ThisNickIsWayTooLong", 1));
    add_user(&mut state, 1001, mesh_user("Bob", 1));
    let t = project(&state, &ByRange, &ProjectOpts::default(), 0);
    let a = numnick(1, 1);
    let pu = &t.users[&a];
    // nick_ts in seconds (p10-border.md §3 "Nick TS").
    assert_eq!(pu.ts, 1_700_000_000);
    // userModeList order (ircu2 ircd/s_user.c:492-507).
    assert_eq!(pu.umodes.letters(), "irx");
    // umode_str's `account:id:flags` (ircu2 ircd/s_user.c:1352-1377).
    assert_eq!(
        pu.account,
        Some(AccountArg {
            name: "alice".into(),
            id: Some(42),
            flags: Some(3)
        })
    );
    assert_eq!(pu.user.len(), USERLEN);
    assert_eq!(pu.realname.len(), REALLEN);
    assert_eq!(pu.ip, "127.0.0.1".parse::<IpAddr>().expect("ip"));
    // A nick over NICKLEN is left out; a foreign user is not projected as ours.
    assert_eq!(t.users.len(), 1);
    assert!(t.skipped.contains(&SessionId(2)));
    assert_eq!(t.sessions[&SessionId(1001)].to_string(), "AFAAB");
    assert_eq!(t.sessions[&SessionId(1)], a);
}

/// A service's pseudo-user shown `+o` (no operator grant) is `+o` on its `N` line, as ircu2 shows an operator.
#[test]
fn a_pseudo_user_shown_as_an_operator_is_plus_o() {
    let mut state = p10_state();
    let mut u = mesh_user("Oper1", 1);
    u.umodes.pseudo_oper = true;
    add_user(&mut state, 1, u);
    let t = project(&state, &ByRange, &ProjectOpts::default(), 0);
    let pu = t.users.values().next().expect("user");
    assert_eq!(pu.umodes.letters(), "o");
}

/// A mesh user's TLS certificate fingerprint (rules 2) is the projection's, for the `+z` argument of its `N`.
#[test]
fn the_tls_fingerprint_is_projected() {
    let mut state = p10_state();
    let mut u = mesh_user("tls", 1);
    u.umodes.tls = true;
    add_user(&mut state, 1, u);
    let sid = *state.users.keys().next().expect("sid");
    state.tls_fingerprints.insert(sid, "0f".repeat(32));
    let t = project(&state, &ByRange, &ProjectOpts::default(), 0);
    let (n, pu) = t.users.iter().next().expect("user");
    assert!(pu.umodes.has('z'));
    assert_eq!(t.fingerprints.get(n), Some(&"0f".repeat(32)));
}

#[test]
fn account_flags_need_an_id() {
    let mut state = p10_state();
    let mut u = mesh_user("a", 1);
    u.account = Some("acct".into());
    u.account_meta = AccountMeta { id: 0, flags: 9 };
    add_user(&mut state, 1, u);
    let t = project(&state, &ByRange, &ProjectOpts::default(), 0);
    let pu = t.users.values().next().expect("user");
    assert_eq!(
        pu.account,
        Some(AccountArg {
            name: "acct".into(),
            id: None,
            flags: None
        })
    );
    assert!(pu.umodes.has('r'));
}

#[test]
fn channels_carry_both_sides_members_modes_bans_and_topic() {
    let mut state = p10_state();
    add_user(&mut state, 1, mesh_user("a", 1));
    add_user(&mut state, 1000, mesh_user("x", 1));
    add_member(
        &mut state,
        "#Chan",
        1,
        Membership {
            op: true,
            voice: false,
            delayed: false,
        },
    );
    add_member(
        &mut state,
        "#Chan",
        1000,
        Membership {
            op: false,
            voice: true,
            delayed: false,
        },
    );
    let c = state.channels.get_mut("#chan").expect("chan");
    c.modes = ChannelModes {
        no_external: true,
        topic_ops: true,
        moderate_noreg: true,
        key: Some("k".into()),
        limit: Some(7),
        ..ChannelModes::default()
    };
    c.bans.insert(
        "*!*@bad".into(),
        ListEntry {
            mask: "*!*@Bad".into(),
            set_by: "a".into(),
            set_at: stamp(1),
        },
    );
    c.bans.insert(
        "*!*@zzz".into(),
        ListEntry {
            mask: "*!*@zzz".into(),
            set_by: "a".into(),
            set_at: stamp(2),
        },
    );
    c.topic = Some(Topic {
        text: "hello".into(),
        set_by: "a!~ident@host".into(),
        set_at: stamp(6_000_000),
    });
    // A channel with only unknown members and a local channel are not projected.
    add_member(&mut state, "#ghost", 77, Membership::default());
    add_member(&mut state, "&local", 1, Membership::default());
    // The peer here does not know +M.
    let opts = ProjectOpts {
        chanmodes: "psmtinrDRcCuZ".into(),
    };
    let t = project(&state, &ByRange, &opts, 0);
    assert_eq!(t.channels.keys().collect::<Vec<_>>(), vec!["#chan"]);
    let pc = &t.channels["#chan"];
    // Channel TS = created.wall_ms / 1000 (p10-border.md §3 "Channel TS").
    assert_eq!(pc.ts, 5000);
    assert_eq!(pc.modes.flags, BTreeSet::from(['n', 't']));
    assert_eq!(
        (pc.modes.limit, pc.modes.key.as_deref()),
        (Some(7), Some("k"))
    );
    // In IRCu's list order, newest first: a server bursts its bans from the head of the list
    // (`send_channel_modes`), and the receiver appends them in that order.
    assert_eq!(pc.bans, vec!["*!*@zzz".to_string(), "*!*@Bad".to_string()]);
    assert_eq!(
        pc.topic,
        Some(MTopic {
            text: "hello".into(),
            setter: "a".into(),
            ts: 6000
        })
    );
    let a = numnick(1, 1);
    let x = ClientNumeric::parse("AFAAA").expect("x");
    assert_eq!(
        pc.members[&a],
        MMember {
            op: Some(999),
            voice: false
        }
    );
    assert_eq!(
        pc.members[&x],
        MMember {
            op: None,
            voice: true
        }
    );
    assert!(t.users[&a].channels.contains("#chan"));
}

#[test]
fn glines_and_jupes_in_seconds() {
    let mut state = p10_state();
    let g = Gline {
        user: "*".into(),
        host: Some("bad.example".into()),
        reason: "go away".into(),
        expire_ms: 2_000_000,
        lastmod: stamp(1_000_000),
        lifetime_ms: 3_000_000,
        addr: None,
        active: true,
        badchan: false,
        realname: false,
        set_by: "oper".into(),
    };
    state.glines.insert(g.key(), g.clone());
    // A record past its lifetime is not projected (gline_alive).
    let mut dead = g.clone();
    dead.host = Some("dead.example".into());
    dead.lifetime_ms = 10;
    state.glines.insert(dead.key(), dead);
    let j = Jupe {
        server: "Juped.Example".into(),
        reason: "r".into(),
        expire_ms: 9_000,
        lastmod: stamp(4_000),
        active: true,
        set_by: String::new(),
    };
    state.jupes.insert(j.key(), j);
    let t = project(&state, &ByRange, &ProjectOpts::default(), 1_500_000);
    assert_eq!(
        t.glines.values().collect::<Vec<_>>(),
        vec![&MGline {
            mask: "*@bad.example".into(),
            active: true,
            expire: 2000,
            lastmod: 1000,
            lifetime: Some(3000),
            reason: "go away".into()
        }]
    );
    assert_eq!(t.jupes["juped.example"].lastmod, 4);
}

/// The flat tree (p10-border.md "Presentation to P10"): one server per member that carries users, at the gateway's
/// numeric plus the member id, and the Hydra server at the gateway's plus 1023, all directly behind the gateway.
#[test]
fn mesh_servers_are_a_flat_tree_behind_the_gateway() {
    let mut state = p10_state();
    let servers = mesh_servers(&state);
    let names: Vec<(String, String, Option<String>)> = servers
        .iter()
        .map(|(n, s)| {
            (
                n.to_string(),
                s.name.clone(),
                s.uplink.map(|u| u.to_string()),
            )
        })
        .collect();
    assert_eq!(
        names,
        vec![
            ("AB".into(), "s1.net".into(), Some("AA".into())),
            ("AC".into(), "s2.net".into(), Some("AA".into())),
            (
                "P]".into(),
                "hydra.mesh.example.net".into(),
                Some("AA".into())
            ),
        ],
        "the gateway member s5 is no server of its own"
    );
    assert_eq!(servers[&sn("P]")].description, HYDRA_DESCRIPTION);
    // A member's server carries the description the member gives itself (`312`, `LINKS`), not the gateway's.
    for n in ["AB", "AC"] {
        assert_eq!(servers[&sn(n)].description, MEMBER_DESCRIPTION, "{n}");
    }
    // A partition leaving s2 out drops its server; a soft split keeps it (P10 sees only the second stage).
    state.side = Some(BTreeSet::from([ServerId(1), ServerId(5)]));
    assert!(!mesh_servers(&state).contains_key(&sn("AC")));
    state.soft_split.insert(ServerId(2), stamp(1));
    assert!(mesh_servers(&state).contains_key(&sn("AC")));
    // No P10 table: nothing.
    state.network.as_mut().expect("net").p10 = None;
    assert!(mesh_servers(&state).is_empty());
}

/// Users take the numnicks the state gives them: an ordinary user on its owner's server, a Hydra session on the
/// Hydra server; a user of a member split off is not shown.
#[test]
fn users_sit_on_their_members_server_or_the_hydra_server() {
    let mut state = p10_state();
    add_user(&mut state, 1, mesh_user("a", 1));
    let mut leaf_user = mesh_user("b", 1);
    leaf_user.owner.server = ServerId(2);
    add_user(&mut state, 2, leaf_user);
    let mut hydra = mesh_user("h", 1);
    hydra.owner.server = ServerId(2);
    hydra.hydra = Some(ircu3_core::state::HydraSession {
        primary: ircu3_core::ids::AttachId {
            origin: hydra.owner,
            n: 1,
        },
        standbys: BTreeMap::new(),
        token_hash: [0; 32],
        ip: String::new(),
        acked_servers: BTreeSet::new(),
        domain: BTreeSet::new(),
    });
    add_user(&mut state, 3, hydra);
    let t = project(&state, &ByRange, &ProjectOpts::default(), 0);
    assert_eq!(t.sessions[&SessionId(1)], numnick(1, 1));
    assert_eq!(t.sessions[&SessionId(2)], numnick(2, 2));
    assert_eq!(t.sessions[&SessionId(3)], numnick(1023, 3));
    assert_eq!(
        user_server(&state, SessionId(3)).map(|(_, s)| s.name),
        Some("hydra.mesh.example.net".to_string())
    );
    state.side = Some(BTreeSet::from([ServerId(1), ServerId(5)]));
    let t = project(&state, &ByRange, &ProjectOpts::default(), 0);
    assert!(!t.sessions.contains_key(&SessionId(2)));
    assert!(
        t.sessions.contains_key(&SessionId(3)),
        "a Hydra session stays"
    );
}

fn sn(s: &str) -> ServerNumeric {
    ServerNumeric::parse(s).expect("numeric")
}

/// A user of the target, for tables built by hand.
pub(crate) fn mesh_muser(nick: &str) -> MUser {
    project_user(&State::new(), &mesh_user(nick, 1))
}
