//! InjectOps and the state hash.

use super::*;

// ---- InjectOps ----

#[test]
fn probe_inject_has_probe_payload_and_no_session() {
    let mut n = node(1, 3);
    let ev = created_event(&inject(&mut n, 1, InjectOp::Probe { value: 3 }));
    assert_eq!(ev.payload, Payload::Probe { value: 3 });
    assert_eq!(ev.session, None);
}

#[test]
fn connect_inject_creates_user() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let out = inject(&mut n, 1, connect(1, "Alice"));
    let ev = created_event(&out);
    assert_eq!(
        ev.payload,
        Payload::UserConnect {
            session: sid(1),
            nick: "Alice".into(),
            ident: "id1".into(),
            host: "h1.example".into(),
        }
    );
    assert_eq!(ev.session, Some((sid(1), Generation(0))));
    assert_eq!(forwarded(&out).get(&LinkId(1)), Some(&vec![(origin(1), 1)]));
    let state = n.snapshot().state;
    let user = &state.users[&sid(1)];
    assert_eq!(
        (user.nick.as_str(), user.ident.as_str(), user.host.as_str()),
        ("Alice", "id1", "h1.example")
    );
    assert_eq!(user.owner, origin(1));
    assert_eq!(state.nicks.get("alice"), Some(&sid(1)));
    assert_eq!(n.audit(0).events, vec![ev]);
}

/// `UserRegister` carries only an account `UserAccount` would take (`rules::valid_account`); the node drops any
/// other and registers the user without an account.
#[test]
fn register_inject_drops_an_invalid_account() {
    let mut n = node(1, 3);
    for (s, account, kept) in [
        (1, "abcdefghijklm", None),
        (2, "a b", None),
        (3, "abcdefghijkl", Some("abcdefghijkl")),
    ] {
        let ev = created_event(&inject(
            &mut n,
            u64::from(s),
            InjectOp::Register {
                session: sid(s),
                nick: format!("user{s}"),
                ident: "a".into(),
                host: "h".into(),
                realname: "r".into(),
                account: Some(account.into()),
                invisible: false,
            },
        ));
        match ev.payload {
            Payload::UserRegister { account, .. } => {
                assert_eq!(account.as_deref(), kept, "{account:?}")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(n.snapshot().state.users[&sid(s)].account.as_deref(), kept);
    }
}

#[test]
fn nick_change_inject_renames_user() {
    let mut n = node(1, 3);
    inject(&mut n, 1, connect(1, "alice"));
    let ev = created_event(&inject(
        &mut n,
        2,
        InjectOp::NickChange {
            session: sid(1),
            nick: "Bob".into(),
        },
    ));
    assert_eq!(
        ev.payload,
        Payload::NickChange {
            session: sid(1),
            nick: "Bob".into(),
        }
    );
    assert_eq!(ev.session, Some((sid(1), Generation(0))));
    assert_eq!(ev.seq, 2);
    let state = n.snapshot().state;
    assert_eq!(state.users[&sid(1)].nick, "Bob");
    assert_eq!(state.nicks.get("bob"), Some(&sid(1)));
    assert_eq!(state.nicks.get("alice"), None);
}

#[test]
fn quit_inject_removes_user() {
    let mut n = node(1, 3);
    inject(&mut n, 1, connect(1, "alice"));
    let ev = created_event(&inject(
        &mut n,
        2,
        InjectOp::Quit {
            session: sid(1),
            reason: "bye".into(),
        },
    ));
    assert_eq!(
        ev.payload,
        Payload::UserQuit {
            session: sid(1),
            reason: "bye".into(),
        }
    );
    assert_eq!(ev.session, Some((sid(1), Generation(0))));
    let snap = n.snapshot();
    assert!(snap.state.users.is_empty());
    assert!(snap.state.nicks.is_empty());
    assert_eq!(snap.counters.events_created, 2);
}

#[test]
fn ops_on_unknown_session_are_created_but_change_nothing() {
    let mut n = node(1, 3);
    let before = n.snapshot().state_hash;
    inject(
        &mut n,
        1,
        InjectOp::NickChange {
            session: sid(9),
            nick: "x".into(),
        },
    );
    inject(
        &mut n,
        2,
        InjectOp::Quit {
            session: sid(9),
            reason: "x".into(),
        },
    );
    assert_eq!(n.audit(0).next, 2);
    assert_eq!(n.snapshot().state_hash, before);
}

// ---- State hash ----

#[test]
fn state_hash_is_hash_of_state() {
    let mut n = node(1, 3);
    let empty = n.snapshot();
    assert_eq!(empty.state_hash, State::new().hash_hex());
    assert_eq!(empty.state_hash.len(), 64);
    inject(&mut n, 1, connect(1, "alice"));
    let snap = n.snapshot();
    assert_eq!(snap.state_hash, snap.state.hash_hex());
    assert_ne!(snap.state_hash, empty.state_hash);
}
