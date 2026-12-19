//! SILENCE: `UserSilence` applies IRCu's `forward_silences`/`apply_ban` (ircu2
//! `m_silence.c` 117-218, `channel.c` 2925-2967) to the replicated list, and `rules::is_silenced` (`s_user.c`
//! `is_silenced` 1598 with `find_ban`, `channel.c` 446-509) decides who is silenced, exceptions (`~`) included.
//!
//! Expected values are written out by hand from the ircu2 sources cited per test.

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, Payload, SilenceChange, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::rules;
use ircu3_core::state::{State, UserModes};

const ALICE: SessionId = SessionId(0xa1);
const BOB: SessionId = SessionId(0xb0);

fn ev(server: u32, wall_ms: u64, session: SessionId, payload: Payload) -> Event {
    Event {
        origin: OriginId {
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        seq: wall_ms,
        stamp: Stamp {
            wall_ms,
            counter: 0,
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        session: Some((session, Generation(0))),
        payload,
    }
}

fn introduce(server: u32, sid: SessionId, nick: &str, ip: &str) -> Event {
    ev(
        server,
        10,
        sid,
        Payload::UserIntroduce {
            account_id: 0,
            account_flags: 0,
            session: sid,
            nick: nick.into(),
            ident: "~id".into(),
            host: format!("{nick}.example.com"),
            ip: ip.into(),
            realname: "r".into(),
            account: None,
            umodes: UserModes::default(),
            tls: false,
            invisible: false,
        },
    )
}

fn silence(server: u32, wall: u64, sid: SessionId, changes: &[(&str, bool)]) -> Event {
    ev(
        server,
        wall,
        sid,
        Payload::UserSilence {
            session: sid,
            changes: changes
                .iter()
                .map(|(mask, on)| SilenceChange {
                    mask: mask.to_string(),
                    on: *on,
                })
                .collect(),
        },
    )
}

fn run(mut s: State, events: &[Event]) -> State {
    for e in events {
        apply(&mut s, e);
    }
    s
}

fn base() -> State {
    run(
        State::new(),
        &[
            introduce(1, ALICE, "alice", "192.0.2.1"),
            introduce(2, BOB, "bob", "192.0.2.2"),
        ],
    )
}

fn silenced(s: &State, from: SessionId, to: SessionId) -> bool {
    rules::is_silenced(&s.users[&from], &s.users[&to], &rules::settings(s))
}

/// `apply_ban` in apply: an addition covered by an entry is dropped, one covering entries replaces them, a removal
/// takes all it covers; additions past `MAXSILES` are refused (a removal in the same event frees a place first).
#[test]
fn user_silence_applies_apply_ban() {
    let s = run(
        base(),
        &[silence(
            1,
            20,
            ALICE,
            &[
                ("*!*@a.example", true),
                ("nick!*@*", true),
                ("*!*@*.example", true),
                ("*!*@B.example", true),
            ],
        )],
    );
    assert_eq!(s.users[&ALICE].silence, ["nick!*@*", "*!*@*.example"]);
    let s = run(s, &[silence(1, 21, ALICE, &[("*!*@*", false)])]);
    assert!(s.users[&ALICE].silence.is_empty());
    let many: Vec<(String, bool)> = (0..30).map(|i| (format!("*!*@h{i}"), true)).collect();
    let mut changes: Vec<(&str, bool)> = many.iter().map(|(m, on)| (m.as_str(), *on)).collect();
    changes.push(("*!*@h1", false));
    let s = run(s, &[silence(1, 22, ALICE, &changes)]);
    let list = &s.users[&ALICE].silence;
    assert_eq!(list.len(), rules::MAX_SILENCE);
    assert!(!list.contains(&"*!*@h1".to_string()));
    assert_eq!(list.last().map(String::as_str), Some("*!*@h25"));
}

/// Only the owner's server changes a user's list (rule 4).
#[test]
fn user_silence_authority() {
    let s = run(base(), &[silence(2, 20, ALICE, &[("*!*@x", true)])]);
    assert!(s.users[&ALICE].silence.is_empty(), "not the owner's server");
}

/// `is_silenced` matches like `find_ban`: nick!user then the host, the IP or an IP mask; an exception wins.
#[test]
fn is_silenced_table() {
    let s = base();
    let cases: &[(&[(&str, bool)], bool)] = &[
        (&[], false),
        (&[("*!*@bob.example.com", true)], true),
        (&[("*!*@BOB.EXAMPLE.COM", true)], true),
        (&[("bob!*@*", true)], true),
        (&[("bob!~id@*", true)], true),
        (&[("bob!other@*", true)], false),
        (&[("*!*@192.0.2.2", true)], true),
        (&[("*!*@192.0.2.0/24", true)], true),
        (&[("*!*@192.0.3.0/24", true)], false),
        (&[("*!*@*.example.com", true)], true),
        (&[("*!*@*.example.com", true), ("~bob!*@*", true)], false),
        (&[("*!*@*.example.com", true), ("~carol!*@*", true)], true),
        (&[("*!*@*.example.org", true)], false),
    ];
    for (i, (changes, want)) in cases.iter().enumerate() {
        let s = run(s.clone(), &[silence(1, 20 + i as u64, ALICE, changes)]);
        assert_eq!(silenced(&s, BOB, ALICE), *want, "{changes:?}");
        assert!(!silenced(&s, ALICE, BOB), "BOB silences nobody");
    }
}

/// A hidden user (`+x` with an account) is still silenced by its real host, as `find_ban`.
#[test]
fn is_silenced_sees_through_hidden_hosts() {
    let s = run(
        base(),
        &[
            ev(
                2,
                11,
                BOB,
                Payload::UserAccount {
                    session: BOB,
                    account: "bobby".into(),
                    id: 0,
                    flags: None,
                },
            ),
            ev(
                2,
                12,
                BOB,
                Payload::UserMode {
                    session: BOB,
                    changes: vec![UserModeChange::HiddenHost { on: true }],
                },
            ),
            silence(1, 20, ALICE, &[("*!*@bob.example.com", true)]),
        ],
    );
    assert!(s.users[&BOB].umodes.hidden_host);
    assert!(silenced(&s, BOB, ALICE));
    let s = run(
        s,
        &[silence(
            1,
            21,
            ALICE,
            &[("*!*@bob.example.com", false), ("*!*@bobby.*", true)],
        )],
    );
    assert!(silenced(&s, BOB, ALICE), "the hidden host");
}
