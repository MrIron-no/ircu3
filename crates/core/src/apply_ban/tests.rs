use proptest::prelude::*;

use super::*;
use crate::event::Payload;
use crate::hlc::Stamp;
use crate::ids::{Generation, Incarnation, OriginId, ServerId};
use crate::state::UserModes;

fn event(seq: u64, session: SessionId, payload: Payload) -> Event {
    let origin = OriginId {
        server: ServerId(1),
        incarnation: Incarnation(1),
    };
    Event {
        origin,
        seq,
        stamp: Stamp {
            wall_ms: 1_000 + seq,
            counter: 0,
            server: origin.server,
            incarnation: origin.incarnation,
        },
        session: Some((session, Generation(0))),
        payload,
    }
}

fn host() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "a.example",
        "A.EXAMPLE",
        "b.a.example",
        "ba.example",
        "[x].example",
        "{X}.example",
        "10.0.0.1",
        "é.example",
    ])
    .prop_map(String::from)
}

fn ip() -> impl Strategy<Value = String> {
    prop_oneof![
        (0u8..4, 0u8..4).prop_map(|(c, d)| format!("10.0.{c}.{d}")),
        (0u8..4).prop_map(|d| format!("2001:db8::{d}")),
        Just(String::new()),
        Just("bogus".to_string()),
    ]
}

/// A user change through apply: a registration, a new address or host, or a removal.
#[derive(Debug, Clone)]
enum Change {
    Introduce(u8, String, String),
    Address(u8, String, String),
    Remove(u8),
}

fn change() -> impl Strategy<Value = Change> {
    prop_oneof![
        4 => (0u8..24, host(), ip()).prop_map(|(s, h, i)| Change::Introduce(s, h, i)),
        1 => (0u8..24, host(), ip()).prop_map(|(s, h, i)| Change::Address(s, h, i)),
        1 => (0u8..24).prop_map(Change::Remove),
    ]
}

fn mask() -> impl Strategy<Value = String> {
    let ident = prop::sample::select(vec!["*", "~u", "*u", "?"]);
    let host = prop::sample::select(vec![
        "a.example",
        "A.example",
        "*.a.example",
        "*a.example",
        "*.example",
        "*",
        "?.example",
        "b.*",
        "{x}.example",
        "*.[X].example",
        "10.0.0.1",
        "10.0.0.0/30",
        "10.0.*",
        "2001:db8::/126",
        "2001:db8::1",
        "*.é.example",
    ]);
    prop_oneof![
        5 => (ident, host).prop_map(|(i, h)| format!("{i}@{h}")),
        1 => prop::sample::select(vec!["$R*", "$Rreal*", "$Rnone"]).prop_map(String::from),
    ]
}

proptest! {
    /// The victims found through the user index are the users the G-line matches, with the index kept by apply.
    #[test]
    fn victims_are_the_matching_users(
        changes in prop::collection::vec(change(), 1..40),
        masks in prop::collection::vec(mask(), 1..8),
    ) {
        let mut state = State::new();
        for (seq, c) in changes.into_iter().enumerate() {
            let seq = seq as u64 + 1;
            let (sid, payload) = match c {
                Change::Introduce(s, host, ip) => {
                    let sid = SessionId(u128::from(s) + 1);
                    let payload = Payload::UserIntroduce {
                        account_id: 0,
                        account_flags: 0,
                        session: sid,
                        nick: format!("n{s}"),
                        ident: "~u".into(),
                        host,
                        ip,
                        realname: "real name".into(),
                        account: None,
                        umodes: UserModes::default(),
                        tls: false,
                        invisible: false,
                    };
                    (sid, payload)
                }
                Change::Address(s, host, ip) => {
                    let sid = SessionId(u128::from(s) + 1);
                    (sid, Payload::UserAddress { session: sid, host, ip })
                }
                Change::Remove(s) => {
                    apply::remove_user(&mut state, SessionId(u128::from(s) + 1));
                    continue;
                }
            };
            crate::apply::apply(&mut state, &event(seq, sid, payload));
            prop_assert!(state.user_index.follows(&state.users));
        }
        for mask in masks {
            let Some(g) = rules::make_gline(&mask, "r", 10_000, 0, true, "op", Stamp::ZERO) else {
                continue;
            };
            let want: BTreeSet<SessionId> = state
                .users
                .iter()
                .filter(|(_, u)| rules::gline_matches(&g, u))
                .map(|(sid, _)| *sid)
                .collect();
            prop_assert_eq!(victims(&mut state, &g), want, "{}", mask);
        }
    }
}
