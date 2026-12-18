//! `ProjectionCheck` against [`project`]: the check says a view is its projection exactly when `project` builds it.

use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId};
use ircu3_core::netconfig::{NetConfig, NetFeatures};
use ircu3_core::state::Topic;
use proptest::prelude::*;

use super::*;
use crate::view::project;

fn stamp(wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(1),
        incarnation: Incarnation(1),
    }
}

fn entry(mask: &str) -> ListEntry {
    ListEntry {
        mask: mask.to_string(),
        set_by: "op".to_string(),
        set_at: stamp(5),
    }
}

fn set_exceptions(s: &mut State, on: bool) {
    s.network = Some(NetConfig {
        version: 1,
        name: "net".into(),
        admin_key: [0; 32],
        members: vec![],
        links: vec![],
        features: NetFeatures {
            ban_exceptions: on,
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
}

/// Users `1..=servers.len()` (an invalid nick where `bad`), channels with random membership, bans and exceptions.
fn state(servers: &[u32], bad: &[bool], chans: &[Vec<u8>], bans: &[u8], exceptions: bool) -> State {
    let mut s = State::new();
    set_exceptions(&mut s, exceptions);
    for (i, server) in servers.iter().enumerate() {
        let nick = if bad.get(i).copied().unwrap_or(false) {
            format!("@u{i}")
        } else {
            format!("u{i}")
        };
        s.nicks
            .insert(nick.to_ascii_lowercase(), SessionId(i as u128 + 1));
        s.users.insert(
            SessionId(i as u128 + 1),
            User {
                ident: format!("~u{i}"),
                host: format!("u{i}.host"),
                nick,
                owner: OriginId {
                    server: ServerId(*server),
                    incarnation: Incarnation(1),
                },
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
    }
    for (c, membership) in chans.iter().enumerate() {
        let key = format!("#c{c}");
        let mut chan = Channel {
            name: format!("#C{c}"),
            created: stamp(10),
            members: BTreeMap::new(),
            modes: Default::default(),
            topic: None,
            bans: BTreeMap::new(),
            excepts: BTreeMap::new(),
            invites: BTreeSet::new(),
        };
        for (i, m) in membership.iter().enumerate().take(servers.len()) {
            if *m == 0 {
                continue;
            }
            let id = SessionId(i as u128 + 1);
            chan.members.insert(
                id,
                Membership {
                    op: *m == 2,
                    voice: false,
                    delayed: false,
                },
            );
            if let Some(u) = s.users.get_mut(&id) {
                u.channels.insert(key.clone());
            }
        }
        let b = bans.get(c).copied().unwrap_or(0);
        for k in 0..b % 3 {
            chan.bans
                .insert(format!("*!*@b{k}"), entry(&format!("*!*@b{k}")));
        }
        for k in 0..b / 3 {
            chan.excepts
                .insert(format!("*!*@e{k}"), entry(&format!("*!*@e{k}")));
        }
        s.channels.insert(key, chan);
    }
    s
}

/// One small change to `s` or `visible` (0: none).
fn mutate(s: &mut State, visible: &mut BTreeSet<ServerId>, which: u8, who: u128) {
    let id = SessionId(who % s.users.len().max(1) as u128 + 1);
    let first_channel = s.channels.keys().next().cloned();
    match which {
        1 => {
            if let Some(u) = s.users.get_mut(&id) {
                u.nick = format!("{}x", u.nick);
            }
        }
        2 => {
            if let Some(u) = s.users.get_mut(&id) {
                u.nick = format!("@{}", u.nick);
            }
        }
        3 => {
            if let Some(u) = s.users.get_mut(&id) {
                u.host = "changed.host".into();
            }
        }
        4 => {
            for chan in s.channels.values_mut() {
                if let Some(m) = chan.members.get_mut(&id) {
                    m.op = !m.op;
                }
            }
        }
        5 => {
            for chan in s.channels.values_mut() {
                chan.bans.insert("*!*@new".into(), entry("*!*@new"));
            }
        }
        6 => {
            for chan in s.channels.values_mut() {
                chan.excepts.insert("*!*@new".into(), entry("*!*@new"));
            }
        }
        7 => {
            for chan in s.channels.values_mut() {
                chan.topic = Some(Topic {
                    text: "new".into(),
                    set_by: "op".into(),
                    set_at: stamp(20),
                });
            }
        }
        8 => {
            let on = rules::ban_exceptions(s);
            set_exceptions(s, !on);
        }
        9 => {
            if let Some(key) = first_channel {
                if let Some(chan) = s.channels.get_mut(&key) {
                    chan.members.remove(&id);
                }
                if let Some(u) = s.users.get_mut(&id) {
                    u.channels.remove(&key);
                }
            }
        }
        10 => {
            if let Some(key) = first_channel {
                if let Some(chan) = s.channels.get_mut(&key) {
                    chan.members.insert(id, Membership::default());
                }
                if let Some(u) = s.users.get_mut(&id) {
                    u.channels.insert(key);
                }
            }
        }
        11 => {
            let server = ServerId(who as u32 % 3 + 1);
            if !visible.remove(&server) {
                visible.insert(server);
            }
        }
        12 => {
            s.users.remove(&id);
        }
        13 => {
            if let Some(key) = first_channel
                && let Some(chan) = s.channels.get_mut(&key)
            {
                chan.name = "#renamed".into();
            }
        }
        _ => {}
    }
}

fn arb_state() -> impl Strategy<Value = State> {
    (
        proptest::collection::vec(1u32..=3, 1..=6),
        proptest::collection::vec(any::<bool>(), 6),
        proptest::collection::vec(proptest::collection::vec(0u8..3, 6), 0..=4),
        proptest::collection::vec(0u8..9, 4),
        any::<bool>(),
    )
        .prop_map(|(servers, bad, chans, bans, exceptions)| {
            state(&servers, &bad, &chans, &bans, exceptions)
        })
}

fn arb_visible() -> impl Strategy<Value = BTreeSet<ServerId>> {
    proptest::collection::btree_set((1u32..=3).prop_map(ServerId), 0..=3)
}

#[test]
fn byte_buffers_are_bin_and_format_1_arrays_still_read() {
    use std::collections::VecDeque;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Old {
        buf: Vec<u8>,
        lines: VecDeque<Vec<u8>>,
    }
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct New {
        #[serde(with = "serde_bytes")]
        buf: Vec<u8>,
        #[serde(with = "super::byte_lines")]
        lines: VecDeque<Vec<u8>>,
    }
    let old = Old {
        buf: b"PRIVMSG #c :hal".to_vec(),
        lines: VecDeque::from([b"JOIN #c".to_vec(), vec![0xff, 0, 0x80]]),
    };
    let new = New {
        buf: old.buf.clone(),
        lines: old.lines.clone(),
    };
    let bytes = crate::handover::encode(&new).expect("encode");
    // bin 8 (0xc4) + length, once for the buffer and once per line.
    assert_eq!(bytes.windows(2).filter(|w| w == &[0xc4, 15]).count(), 1);
    assert!(bytes.windows(2).any(|w| w == [0xc4, 7]));
    assert!(bytes.windows(2).any(|w| w == [0xc4, 3]));
    let back: New = crate::handover::decode(&bytes).expect("decode");
    assert_eq!(back, new);
    let from_old: New =
        crate::handover::decode(&crate::handover::encode(&old).expect("encode")).expect("decode");
    assert_eq!(from_old, new);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    /// The view projected from one state, checked against the same state changed a little (or not at all), and
    /// against an unrelated one.
    #[test]
    fn check_agrees_with_project(
        s1 in arb_state(),
        vis1 in arb_visible(),
        other in arb_state(),
        other_vis in arb_visible(),
        unrelated in proptest::bool::weighted(0.2),
        change in 0u8..16,
        who in any::<u128>(),
        me in 1u128..=6,
    ) {
        let me = SessionId((me - 1) % s1.users.len() as u128 + 1);
        let view = project(&s1, &vis1, me).expect("me is a user");
        let (mut s2, mut vis2) = if unrelated { (other, other_vis) } else { (s1.clone(), vis1.clone()) };
        mutate(&mut s2, &mut vis2, change, who);
        let want = project(&s2, &vis2, me).as_ref() == Some(&view);
        prop_assert_eq!(ProjectionCheck::new(&s2, &vis2).is_projection(&view), want);
        // The per-channel memo is shared by every client: checking others first changes nothing.
        let mut shared = ProjectionCheck::new(&s2, &vis2);
        for id in s2.users.keys().copied().collect::<Vec<_>>() {
            if let Some(v) = project(&s2, &vis2, id) {
                prop_assert!(shared.is_projection(&v));
            }
        }
        prop_assert_eq!(shared.is_projection(&view), want);
    }

    /// The views built with the per-channel memo are `project`'s, for every user of the state, whichever order
    /// the memo is filled in.
    #[test]
    fn build_agrees_with_project(
        s in arb_state(),
        visible in arb_visible(),
        change in 0u8..16,
        who in any::<u128>(),
        reverse in any::<bool>(),
    ) {
        let (mut s, mut visible) = (s, visible);
        mutate(&mut s, &mut visible, change, who);
        let mut ids: Vec<SessionId> = s.users.keys().copied().collect();
        ids.push(SessionId(99));
        if reverse {
            ids.reverse();
        }
        let mut build = ProjectionBuild::new(&s, &visible);
        for id in ids {
            prop_assert_eq!(build.project(id), project(&s, &visible, id));
        }
    }
}
