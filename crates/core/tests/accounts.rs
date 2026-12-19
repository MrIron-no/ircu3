//! Accounts follow ircu network-wide (IRCu's account rules): an account is set once and never renamed
//! or cleared; only its id and flags change afterwards, as ircu2's `ms_account` (`ircd/m_account.c` on
//! `origin/main`, lines 140-186) allows. Account names are at most `ACCOUNTLEN` 12 (`include/ircd_defs.h:71`).
//!
//! Expected values are written out by hand from the ircu2 sources cited per test; they are never derived from the
//! code under test.

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::rules;
use ircu3_core::state::{AccountMeta, State, UserModes};

const ALICE: SessionId = SessionId(0xa1);

fn o(server: u32) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

fn ev(wall_ms: u64, payload: Payload) -> Event {
    Event {
        origin: o(1),
        seq: wall_ms,
        stamp: Stamp {
            wall_ms,
            counter: 0,
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        session: Some((ALICE, Generation(0))),
        payload,
    }
}

fn introduce(account: Option<&str>) -> Event {
    ev(
        10,
        Payload::UserIntroduce {
            account_id: 0,
            account_flags: 0,
            session: ALICE,
            nick: "alice".into(),
            ident: "alice".into(),
            host: "alice.example".into(),
            ip: "192.0.2.1".into(),
            realname: "Alice".into(),
            account: account.map(str::to_owned),
            umodes: UserModes::default(),
            tls: false,
            invisible: false,
        },
    )
}

fn account(wall: u64, name: &str, id: u64, flags: Option<u64>) -> Event {
    ev(
        wall,
        Payload::UserAccount {
            session: ALICE,
            account: name.into(),
            id,
            flags,
        },
    )
}

fn run(events: &[Event]) -> State {
    let mut s = State::new();
    for e in events {
        apply(&mut s, e);
    }
    s
}

/// The user's account and its metadata after `events`.
fn after(events: &[Event]) -> (Option<String>, AccountMeta) {
    let s = run(events);
    let u = &s.users[&ALICE];
    (u.account.clone(), u.account_meta)
}

fn meta(id: u64, flags: u64) -> AccountMeta {
    AccountMeta { id, flags }
}

/// A login before registration brings its id with the introduction, as ircu2's `N` line carries `account:id`
/// (`umode_str`, `ircd/s_user.c` 1352-1377); without an account the id is ignored. A later `UserAccount` with another
/// id changes nothing (`m_account.c` 157-160).
#[test]
fn the_introduction_carries_the_account_id() {
    let with_id = |account: Option<&str>| {
        let mut e = introduce(account);
        if let Payload::UserIntroduce { account_id, .. } = &mut e.payload {
            *account_id = 42;
        }
        e
    };
    assert_eq!(
        after(&[with_id(Some("alice"))]),
        (Some("alice".into()), meta(42, 0))
    );
    assert_eq!(after(&[with_id(None)]), (None, meta(0, 0)));
    assert_eq!(
        after(&[with_id(Some("alice")), account(11, "alice", 7, None)]),
        (Some("alice".into()), meta(42, 0))
    );
}

/// ircu2 `ACCOUNTLEN` is 12 (`include/ircd_defs.h:71`).
#[test]
fn accountlen_is_ircu2s() {
    assert_eq!(rules::ACCOUNTLEN, 12);
    assert!(rules::valid_account("abcdefghijkl"));
    assert!(!rules::valid_account("abcdefghijklm"));
    assert!(!rules::valid_account(""));
    assert!(!rules::valid_account("has space"));
    assert!(!rules::valid_account("a:b"));
    assert!(rules::valid_account("Alice_[1]"));
}

/// The apply table of `UserAccount` (ircu2 `m_account.c` 140-186):
/// - no account yet: the name is taken if at most `ACCOUNTLEN` (164-169 ignore a longer one), with a non-zero id
///   (171-175) and the flags when given (182-186);
/// - an account already: another name changes nothing (147-150, a protocol violation), the same name may bring a
///   first id (151-156) and flags (182-186); a different non-zero id changes nothing (157-160), flags included.
#[test]
fn user_account_apply_table() {
    let intro = introduce(None);
    let cases: Vec<(&str, Vec<Event>, Option<&str>, AccountMeta)> = vec![
        (
            "set once",
            vec![account(11, "acct", 0, None)],
            Some("acct"),
            meta(0, 0),
        ),
        (
            "set with id and flags",
            vec![account(11, "acct", 42, Some(7))],
            Some("acct"),
            meta(42, 7),
        ),
        (
            "longer than ACCOUNTLEN ignored",
            vec![account(11, "abcdefghijklm", 42, Some(7))],
            None,
            meta(0, 0),
        ),
        (
            "exactly ACCOUNTLEN taken",
            vec![account(11, "abcdefghijkl", 0, None)],
            Some("abcdefghijkl"),
            meta(0, 0),
        ),
        (
            "invalid characters ignored",
            vec![account(11, "a b", 0, None)],
            None,
            meta(0, 0),
        ),
        (
            "empty name (no logout) ignored",
            vec![account(11, "", 0, None)],
            None,
            meta(0, 0),
        ),
        (
            "rename is a no-op",
            vec![
                account(11, "acct", 42, Some(7)),
                account(12, "other", 42, Some(9)),
            ],
            Some("acct"),
            meta(42, 7),
        ),
        (
            "rename differing only in case is a no-op (strcmp)",
            vec![
                account(11, "acct", 0, None),
                account(12, "ACCT", 0, Some(1)),
            ],
            Some("acct"),
            meta(0, 0),
        ),
        (
            "clear (empty name) is a no-op",
            vec![
                account(11, "acct", 42, Some(7)),
                account(12, "", 0, Some(0)),
            ],
            Some("acct"),
            meta(42, 7),
        ),
        (
            "flags update",
            vec![
                account(11, "acct", 42, Some(7)),
                account(12, "acct", 0, Some(3)),
            ],
            Some("acct"),
            meta(42, 3),
        ),
        (
            "flags update to zero",
            vec![
                account(11, "acct", 42, Some(7)),
                account(12, "acct", 42, Some(0)),
            ],
            Some("acct"),
            meta(42, 0),
        ),
        (
            "same name without flags keeps them",
            vec![
                account(11, "acct", 42, Some(7)),
                account(12, "acct", 0, None),
            ],
            Some("acct"),
            meta(42, 7),
        ),
        (
            "first id adopted",
            vec![
                account(11, "acct", 0, None),
                account(12, "acct", 42, Some(1)),
            ],
            Some("acct"),
            meta(42, 1),
        ),
        (
            "different id is a no-op, flags included",
            vec![
                account(11, "acct", 42, Some(7)),
                account(12, "acct", 43, Some(1)),
            ],
            Some("acct"),
            meta(42, 7),
        ),
    ];
    for (name, events, want_account, want_meta) in cases {
        let mut all = vec![intro.clone()];
        all.extend(events);
        let (got_account, got_meta) = after(&all);
        assert_eq!(got_account.as_deref(), want_account, "{name}");
        assert_eq!(got_meta, want_meta, "{name}");
    }
}

/// An account given at introduction (the NICK burst's account, ircu2 `s_user.c` 1258-1279) is fixed the same way.
#[test]
fn account_from_introduction_is_fixed() {
    let (acct, m) = after(&[introduce(Some("acct")), account(11, "other", 0, None)]);
    assert_eq!(acct.as_deref(), Some("acct"));
    assert_eq!(m, meta(0, 0));
    let (acct, m) = after(&[introduce(Some("acct")), account(11, "acct", 5, Some(2))]);
    assert_eq!(acct.as_deref(), Some("acct"));
    assert_eq!(m, meta(5, 2));
}

/// `UserAccount` for a user that is gone changes nothing (ircu2 `m_account.c` 131-132).
#[test]
fn unknown_user_is_ignored() {
    let s = run(&[account(11, "acct", 1, Some(1))]);
    assert!(s.users.is_empty());
}
