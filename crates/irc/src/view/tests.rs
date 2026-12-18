use super::*;
use ircu3_core::ids::{Generation, Incarnation, OriginId};
use ircu3_core::netconfig::{NetConfig, NetFeatures};
use ircu3_core::state::{Channel, ListEntry, User};
use proptest::prelude::*;

const ME: SessionId = SessionId(1);
const BOB: SessionId = SessionId(2);
const CAROL: SessionId = SessionId(3);
const DAVE: SessionId = SessionId(4);

fn stamp(wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(1),
        incarnation: Incarnation(1),
    }
}

fn user(nick: &str, server: u32) -> User {
    User {
        nick: nick.to_string(),
        ident: format!("~{nick}"),
        host: format!("{nick}.host"),
        owner: OriginId {
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        generation: Generation(0),
        realname: String::new(),
        account: None,
        away: None,
        channels: BTreeSet::new(),
        invisible: false,
        nick_ts: ircu3_core::hlc::Stamp::ZERO,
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

fn entry(mask: &str) -> ListEntry {
    ListEntry {
        mask: mask.to_string(),
        set_by: "op".to_string(),
        set_at: stamp(5),
    }
}

fn add_user(state: &mut State, id: SessionId, nick: &str, server: u32) {
    state.users.insert(id, user(nick, server));
    state.nicks.insert(nick.to_ascii_lowercase(), id);
}

fn add_channel(state: &mut State, name: &str, members: &[(SessionId, Membership)]) {
    let key = name.to_ascii_lowercase();
    let mut chan = Channel {
        name: name.to_string(),
        created: stamp(10),
        members: BTreeMap::new(),
        modes: ChannelModes::default(),
        topic: None,
        bans: BTreeMap::new(),
        excepts: BTreeMap::new(),
        invites: BTreeSet::new(),
    };
    for (id, m) in members {
        chan.members.insert(*id, *m);
        if let Some(u) = state.users.get_mut(id) {
            u.channels.insert(key.clone());
        }
    }
    state.channels.insert(key, chan);
}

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
const VOICE: Membership = Membership {
    op: false,
    voice: true,
    delayed: false,
};

fn visible(servers: &[u32]) -> BTreeSet<ServerId> {
    servers.iter().map(|s| ServerId(*s)).collect()
}

fn shown_user(nick: &str, server: u32) -> ShownUser {
    ShownUser {
        nick: nick.to_string(),
        ident: format!("~{nick}"),
        host: format!("{nick}.host"),
        server: Some(ServerId(server)),
        account: None,
        away: None,
        realname: String::new(),
        oper: false,
    }
}

/// me@1, bob@2, carol@3, dave@1. #a: me(op), bob, carol(voice). #b: bob, dave (me not in it). #c: me only.
fn sample() -> State {
    let mut s = State::new();
    add_user(&mut s, ME, "Me", 1);
    add_user(&mut s, BOB, "Bob", 2);
    add_user(&mut s, CAROL, "Carol", 3);
    add_user(&mut s, DAVE, "Dave", 1);
    add_channel(&mut s, "#A", &[(ME, OP), (BOB, PLAIN), (CAROL, VOICE)]);
    add_channel(&mut s, "#b", &[(BOB, PLAIN), (DAVE, PLAIN)]);
    add_channel(&mut s, "#c", &[(ME, PLAIN)]);
    let a = s.channels.get_mut("#a").expect("#a");
    a.modes.topic_ops = true;
    a.modes.key = Some("k".into());
    a.topic = Some(Topic {
        text: "hello".into(),
        set_by: "Me".into(),
        set_at: stamp(20),
    });
    a.bans.insert("*!*@bad".into(), entry("*!*@Bad"));
    a.excepts.insert("*!*@good".into(), entry("*!*@Good"));
    s
}

#[test]
fn none_when_me_absent() {
    let s = sample();
    assert_eq!(project(&s, &visible(&[1, 2, 3]), SessionId(99)), None);
    assert_eq!(project(&State::new(), &visible(&[1]), ME), None);
}

/// `sample` on a network whose signed config enables ban exceptions.
fn sample_with_exceptions() -> State {
    let mut s = sample();
    s.network = Some(NetConfig {
        version: 1,
        name: "net".into(),
        admin_key: [0; 32],
        members: vec![],
        links: vec![],
        features: NetFeatures {
            ban_exceptions: true,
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
    });
    s
}

#[test]
fn excepts_are_hidden_while_the_network_has_them_off() {
    let s = sample();
    let v = project(&s, &visible(&[1, 2, 3]), ME).expect("view");
    assert!(v.channels["#a"].excepts.is_empty());
    assert_eq!(
        v.channels["#a"].bans,
        BTreeSet::from(["*!*@Bad".to_string()])
    );
}

#[test]
fn all_visible_shows_my_channels_and_their_members() {
    let s = sample_with_exceptions();
    let v = project(&s, &visible(&[1, 2, 3]), ME).expect("view");
    assert_eq!(v.me, ME);
    assert_eq!(v.channels.keys().collect::<Vec<_>>(), vec!["#a", "#c"]);
    let a = &v.channels["#a"];
    assert_eq!(a.name, "#A");
    assert_eq!(a.created, stamp(10));
    assert_eq!(
        a.members,
        BTreeMap::from([(ME, OP), (BOB, PLAIN), (CAROL, VOICE)])
    );
    assert!(a.modes.topic_ops);
    assert_eq!(a.modes.key.as_deref(), Some("k"));
    assert_eq!(a.topic.as_ref().map(|t| t.text.as_str()), Some("hello"));
    assert_eq!(a.bans, BTreeSet::from(["*!*@Bad".to_string()]));
    assert_eq!(a.excepts, BTreeSet::from(["*!*@Good".to_string()]));
    assert_eq!(v.channels["#c"].members, BTreeMap::from([(ME, PLAIN)]));
    // Dave shares no channel with me: not shown.
    assert_eq!(
        v.users,
        BTreeMap::from([
            (ME, shown_user("Me", 1)),
            (BOB, shown_user("Bob", 2)),
            (CAROL, shown_user("Carol", 3)),
        ])
    );
}

#[test]
fn invisible_servers_filter_members_and_users() {
    let s = sample();
    let v = project(&s, &visible(&[1, 3]), ME).expect("view");
    assert_eq!(
        v.channels["#a"].members,
        BTreeMap::from([(ME, OP), (CAROL, VOICE)])
    );
    assert_eq!(v.users.keys().copied().collect::<Vec<_>>(), vec![ME, CAROL]);
    // Channel state other than members is not filtered.
    assert_eq!(v.channels["#a"].bans.len(), 1);
}

/// Bob (owner on 2) as a Hydra session with a standby on 4, acked or not.
fn with_hydra_bob(acked: bool) -> State {
    use ircu3_core::ids::AttachId;
    use ircu3_core::state::{HydraSession, Standby};
    let mut s = sample();
    let origin = |server| OriginId {
        server: ServerId(server),
        incarnation: Incarnation(1),
    };
    let standby = AttachId {
        origin: origin(4),
        n: 9,
    };
    s.users.get_mut(&BOB).expect("bob").hydra = Some(HydraSession {
        primary: AttachId {
            origin: origin(2),
            n: 1,
        },
        standbys: BTreeMap::from([(
            standby,
            Standby {
                acked,
                since: stamp(3),
                uplinks: Default::default(),
            },
        )]),
        token_hash: [0; 32],
        ip: String::new(),
        acked_servers: if acked {
            BTreeSet::from([ServerId(4)])
        } else {
            BTreeSet::new()
        },
        domain: BTreeSet::new(),
    });
    s
}

/// A Hydra user whose owner's server is not visible but who has an eligible standby on a visible server is
/// still shown (no QUIT in the window before the `Partition` promotes it); an unacked standby does not count.
#[test]
fn hydra_user_shown_through_an_eligible_standby() {
    let v = project(&with_hydra_bob(true), &visible(&[1, 3, 4]), ME).expect("view");
    assert!(v.channels["#a"].members.contains_key(&BOB));
    assert_eq!(v.users[&BOB], shown_user("Bob", 2));
    let v = project(&with_hydra_bob(false), &visible(&[1, 3, 4]), ME).expect("view");
    assert!(!v.channels["#a"].members.contains_key(&BOB));
    assert!(!v.users.contains_key(&BOB));
}

#[test]
fn me_always_included_even_if_my_server_invisible() {
    let s = sample();
    let v = project(&s, &BTreeSet::new(), ME).expect("view");
    assert_eq!(v.users.keys().copied().collect::<Vec<_>>(), vec![ME]);
    assert_eq!(v.channels.len(), 2);
    assert_eq!(v.channels["#a"].members, BTreeMap::from([(ME, OP)]));
    assert_eq!(v.channels["#c"].members, BTreeMap::from([(ME, PLAIN)]));
}

#[test]
fn me_without_channels_sees_only_myself() {
    let mut s = sample();
    add_user(&mut s, SessionId(7), "Lonely", 1);
    let v = project(&s, &visible(&[1, 2, 3]), SessionId(7)).expect("view");
    assert!(v.channels.is_empty());
    assert_eq!(
        v.users,
        BTreeMap::from([(SessionId(7), shown_user("Lonely", 1))])
    );
}

#[test]
fn only_channels_containing_me() {
    let s = sample();
    // Dave is in #b only.
    let v = project(&s, &visible(&[1, 2, 3]), DAVE).expect("view");
    assert_eq!(v.channels.keys().collect::<Vec<_>>(), vec!["#b"]);
    assert_eq!(v.users.keys().copied().collect::<Vec<_>>(), vec![BOB, DAVE]);
}

#[test]
fn view_serializes_round_trip() {
    let s = sample();
    let v = project(&s, &visible(&[1, 2, 3]), ME).expect("view");
    let json = serde_json::to_string(&v).expect("json");
    let back: ShownView = serde_json::from_str(&json).expect("parse");
    assert_eq!(back, v);
}

fn arb_state() -> impl Strategy<Value = (State, SessionId)> {
    // Up to 6 users over servers 1..=3, up to 4 channels with random membership.
    (
        proptest::collection::vec(1u32..=3, 1..=6),
        proptest::collection::vec(proptest::collection::vec(0u8..3, 6), 0..=4),
        0usize..6,
    )
        .prop_map(|(servers, chans, me)| {
            let mut s = State::new();
            for (i, server) in servers.iter().enumerate() {
                add_user(&mut s, SessionId(i as u128 + 1), &format!("u{i}"), *server);
            }
            for (c, membership) in chans.iter().enumerate() {
                let members: Vec<_> = membership
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i < servers.len())
                    .filter_map(|(i, m)| match m {
                        0 => None,
                        1 => Some((SessionId(i as u128 + 1), PLAIN)),
                        _ => Some((SessionId(i as u128 + 1), OP)),
                    })
                    .collect();
                add_channel(&mut s, &format!("#c{c}"), &members);
            }
            let me = SessionId((me % servers.len()) as u128 + 1);
            (s, me)
        })
}

proptest! {
    #[test]
    fn prop_projection_invariants(
        (s, me) in arb_state(),
        vis in proptest::collection::btree_set(1u32..=3, 0..=3),
    ) {
        let visible: BTreeSet<ServerId> = vis.into_iter().map(ServerId).collect();
        let v = project(&s, &visible, me).expect("me present");
        // Deterministic.
        prop_assert_eq!(project(&s, &visible, me), Some(v.clone()));
        prop_assert_eq!(v.me, me);
        prop_assert!(v.users.contains_key(&me));
        // Exactly the channels containing me.
        let mine: Vec<&String> = s.channels.iter()
            .filter(|(_, c)| c.members.contains_key(&me)).map(|(k, _)| k).collect();
        prop_assert_eq!(v.channels.keys().collect::<Vec<_>>(), mine);
        let mut expected_users = BTreeSet::from([me]);
        for (key, ch) in &v.channels {
            let full = &s.channels[key];
            prop_assert!(ch.members.contains_key(&me));
            for (id, m) in &full.members {
                let shown = *id == me || visible.contains(&s.users[id].owner.server);
                prop_assert_eq!(ch.members.get(id), shown.then_some(m));
                if shown {
                    expected_users.insert(*id);
                }
            }
        }
        prop_assert_eq!(v.users.keys().copied().collect::<BTreeSet<_>>(), expected_users);
    }
}

// ---- ----

#[test]
fn delayed_members_are_hidden_but_the_client_sees_itself() {
    let mut s = sample();
    let delayed = Membership {
        delayed: true,
        ..PLAIN
    };
    {
        let a = s.channels.get_mut("#a").expect("#a");
        a.members.insert(BOB, delayed);
        a.members.insert(ME, delayed);
    }
    let v = project(&s, &visible(&[1, 2, 3]), ME).expect("view");
    let a = &v.channels["#a"];
    assert!(
        !a.members.contains_key(&BOB),
        "a delayed member is not shown"
    );
    assert_eq!(a.members.get(&ME), Some(&delayed), "the client itself is");
    assert!(a.was_deljoins, "-D with delayed members shows +d");
    // Bob sees neither himself hidden nor me.
    let vb = project(&s, &visible(&[1, 2, 3]), BOB).expect("view");
    assert!(!vb.channels["#a"].members.contains_key(&ME));
    assert!(vb.channels["#a"].members.contains_key(&BOB));
    // Under +D there is no +d.
    s.channels.get_mut("#a").expect("#a").modes.del_joins = true;
    let v = project(&s, &visible(&[1, 2, 3]), ME).expect("view");
    assert!(!v.channels["#a"].was_deljoins);
}

#[test]
fn tls_only_with_a_member_off_tls_shows_z() {
    let mut s = sample();
    s.channels.get_mut("#a").expect("#a").modes.tls_only = true;
    for id in [ME, BOB, CAROL] {
        s.users.get_mut(&id).expect("user").umodes.tls = true;
    }
    let v = project(&s, &visible(&[1, 2, 3]), ME).expect("view");
    assert!(!v.channels["#a"].tls_insecure);
    s.users.get_mut(&CAROL).expect("carol").umodes.tls = false;
    let v = project(&s, &visible(&[1, 2, 3]), ME).expect("view");
    assert!(v.channels["#a"].tls_insecure);
    // Not +Z: no +z.
    s.channels.get_mut("#a").expect("#a").modes.tls_only = false;
    let v = project(&s, &visible(&[1, 2, 3]), ME).expect("view");
    assert!(!v.channels["#a"].tls_insecure);
}

#[test]
fn users_show_displayed_host_account_away_realname_and_oper() {
    let mut s = sample();
    {
        let bob = s.users.get_mut(&BOB).expect("bob");
        bob.account = Some("bobacct".into());
        bob.umodes.hidden_host = true;
        bob.away = Some("lunch".into());
        bob.realname = "Bob B".into();
        bob.oper = Some(ircu3_core::oper::OperGrant::Service {
            class: "oper".into(),
            scope: None,
        });
    }
    let v = project(&s, &visible(&[1, 2, 3]), ME).expect("view");
    let bob = &v.users[&BOB];
    assert_eq!(
        bob.host, "bobacct.users.undernet.org",
        "IRCu's HIDDEN_HOST default"
    );
    assert_eq!(bob.ident, "~Bob");
    assert_eq!(bob.account.as_deref(), Some("bobacct"));
    assert_eq!(bob.away.as_deref(), Some("lunch"));
    assert_eq!(bob.realname, "Bob B");
    assert!(bob.oper);
    // +x without an account keeps the real host.
    s.users.get_mut(&BOB).expect("bob").account = None;
    let v = project(&s, &visible(&[1, 2, 3]), ME).expect("view");
    assert_eq!(v.users[&BOB].host, "Bob.host");
}
