//! Operator classes: operator grants from the account backend (services) with a SASL login, on the `channel` harness: at
//! registration (applied right after the introduction), after registration (at once), and refused (an unknown class
//! or a non-member scope: the login stands, no operator).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::oper::{OperGrant, OperScope};
use ircu3_core::privs::Priv;
use ircu3_core::rules;

use crate::commands::tests::channel::*;
use crate::sasl::{AuthResult, ServiceOper};
use crate::server::{ConnId, PeerInfo, ServerInput, ServerOutput};

/// `AUTHENTICATE PLAIN` as `account`, answered with success carrying `oper`. The outputs of the answer.
fn login(h: &mut H, conn: ConnId, account: &str, oper: Option<ServiceOper>) -> Vec<ServerOutput> {
    login_with_id(h, conn, account, 0, oper)
}

/// [`login`] with the backend's account id.
fn login_with_id(
    h: &mut H,
    conn: ConnId,
    account: &str,
    account_id: u64,
    oper: Option<ServiceOper>,
) -> Vec<ServerOutput> {
    login_with_meta(h, conn, account, account_id, 0, oper)
}

/// [`login`] with the backend's account id and flags.
fn login_with_meta(
    h: &mut H,
    conn: ConnId,
    account: &str,
    account_id: u64,
    account_flags: u64,
    oper: Option<ServiceOper>,
) -> Vec<ServerOutput> {
    h.send(conn, "AUTHENTICATE PLAIN");
    let payload = BASE64.encode(format!("\0{account}\0secret"));
    let data = format!("AUTHENTICATE {payload}\r\n").into_bytes();
    let out = h
        .server
        .handle(t(h.now_ms), ServerInput::ClientBytes { conn, data });
    let attempt = out
        .iter()
        .find_map(|o| match o {
            ServerOutput::AuthRequest { attempt, .. } => Some(*attempt),
            _ => None,
        })
        .expect("an auth request");
    let result = AuthResult::Success {
        account: account.to_string(),
        account_id,
        account_flags,
        oper,
    };
    let out = h.server.handle(
        t(h.now_ms),
        ServerInput::AuthResult {
            conn,
            attempt,
            result,
        },
    );
    let mut rest = Vec::new();
    let mut warnings = Vec::new();
    for o in out {
        match o {
            o @ ServerOutput::Warning { .. } => warnings.push(o),
            o => rest.push(o),
        }
    }
    h.absorb(rest);
    warnings
}

fn open(h: &mut H, id: u64) -> ConnId {
    let conn = ConnId(id);
    h.input(ServerInput::ClientOpen {
        conn,
        peer: PeerInfo {
            ip: format!("192.0.2.{id}"),
            ..PeerInfo::default()
        },
    });
    h.send(conn, "CAP REQ :sasl");
    conn
}

fn register(h: &mut H, conn: ConnId, nick: &str) -> Vec<String> {
    h.send(
        conn,
        &format!("NICK {nick}\r\nUSER {nick} 0 * :Real\r\nCAP END"),
    );
    let lines = h.take(conn);
    assert!(has(&lines, " 001 "), "no welcome: {lines:?}");
    lines
}

fn grant(class: &str, scope: Option<&[&str]>) -> Option<ServiceOper> {
    Some(ServiceOper {
        class: class.into(),
        scope: scope.map(|s| s.iter().map(|n| n.to_string()).collect()),
    })
}

#[test]
fn a_grant_with_the_login_makes_an_operator_at_registration() {
    let mut h = H::ready();
    let a = open(&mut h, 1);
    login(&mut h, a, "alice", grant("admin", None));
    let lines = register(&mut h, a, "alice");
    let state = h.server.state();
    let user = &state.users[&h.server.session_of(a).expect("registered")];
    assert_eq!(
        user.oper,
        Some(OperGrant::Service {
            class: "admin".into(),
            scope: None,
        })
    );
    let auth = rules::oper_authority(state, user).expect("an operator");
    assert!(auth.has(Priv::Set), "admin class");
    assert!(has(&lines, " MODE alice :+o"), "{lines:?}");
    assert!(has(&lines, " 381 alice "), "{lines:?}");
    assert!(
        has(
            &lines,
            "*** You are an operator of class admin (scope: network)"
        ),
        "{lines:?}"
    );
    assert!(h.server.is_oper(a));
    // Logging out is not possible for a non-Hydra user here, and the grant would stay anyway (services remove it).
}

#[test]
fn a_grant_with_a_login_after_registration_applies_at_once() {
    let mut h = H::ready();
    let a = open(&mut h, 1);
    register(&mut h, a, "alice");
    login(&mut h, a, "alice", grant("helper", Some(&["hub1"])));
    let lines = h.take(a);
    assert!(has(&lines, " 903 alice "), "{lines:?}");
    assert!(has(&lines, " 381 alice "), "{lines:?}");
    let state = h.server.state();
    let user = &state.users[&h.server.session_of(a).expect("registered")];
    assert_eq!(user.account.as_deref(), Some("alice"));
    let hub1 = h.server.node().origin().server;
    assert_eq!(
        user.oper,
        Some(OperGrant::Service {
            class: "helper".into(),
            scope: Some(OperScope::Servers(vec![hub1])),
        })
    );
}

/// An unknown class, or a scope naming no member, refuses the grant (a warning for the host's log), not the login.
#[test]
fn a_bad_grant_is_refused_but_the_login_stands() {
    for (id, bad) in [
        (1, grant("nope", None)),
        (2, grant("oper", Some(&["hub9"]))),
    ] {
        let mut h = H::ready();
        let a = open(&mut h, id);
        register(&mut h, a, "alice");
        let warnings = login(&mut h, a, "alice", bad.clone());
        assert_eq!(warnings.len(), 1, "{bad:?}: {warnings:?}");
        let lines = h.take(a);
        assert!(has(&lines, " 903 alice "), "{lines:?}");
        assert!(!has(&lines, " 381 "), "{lines:?}");
        assert!(!h.server.is_oper(a));
        let state = h.server.state();
        let user = &state.users[&h.server.session_of(a).expect("registered")];
        assert_eq!(user.account.as_deref(), Some("alice"));
        assert_eq!(user.oper, None);
    }
}

/// A service grant whose class the network config dropped stays in the record (the
/// ircd never removes a service grant) but does not count as an operator: no operator command, no PRIVS, until the
/// class comes back.
#[test]
fn a_service_grant_of_a_deleted_class_is_no_operator() {
    let mut h = H::ready();
    let a = open(&mut h, 1);
    login(&mut h, a, "alice", grant("oper", None));
    register(&mut h, a, "alice");
    assert!(h.server.is_oper(a));
    let mut config = feature_config(1, false);
    config.oper_classes.retain(|c| c.name != "oper");
    h.next_host_request += 1;
    let request = ircu3_node::io::RequestId(h.next_host_request);
    h.input(ServerInput::Node(
        ircu3_node::io::Input::ProposeNetworkConfig {
            request,
            signature: config.sign(&ADMIN),
            config,
            expect_head: None,
        },
    ));
    let session = h.server.session_of(a).expect("registered");
    assert!(h.server.state().users[&session].oper.is_some(), "kept");
    assert!(!h.server.is_oper(a), "no class, no operator");
    assert!(has(&h.cmd(a, "PRIVS"), " 481 alice "));
    assert!(has(&h.cmd(a, "CLOSE"), " 481 alice "));
}

/// The backend's account id (ircu2 `acc_id`) is replicated by the owner server: with a login before registration, a
/// follow-up `UserAccount` for the same name right after the introduction (a first non-zero id); with a login after
/// registration, in the `UserAccount` itself. No id leaves it 0.
#[test]
fn the_backend_account_id_is_replicated() {
    let mut h = H::ready();
    let a = open(&mut h, 1);
    login_with_id(&mut h, a, "alice", 4242, None);
    register(&mut h, a, "alice");
    let session = h.server.session_of(a).expect("registered");
    let user = &h.server.state().users[&session];
    assert_eq!(user.account.as_deref(), Some("alice"));
    assert_eq!(user.account_meta.id, 4242);

    let b = open(&mut h, 2);
    register(&mut h, b, "bob");
    login_with_id(&mut h, b, "bob", 77, None);
    let session = h.server.session_of(b).expect("registered");
    let user = &h.server.state().users[&session];
    assert_eq!(user.account.as_deref(), Some("bob"));
    assert_eq!(user.account_meta.id, 77);

    let c = open(&mut h, 3);
    login(&mut h, c, "carol", None);
    register(&mut h, c, "carol");
    let session = h.server.session_of(c).expect("registered");
    assert_eq!(h.server.state().users[&session].account_meta.id, 0);
}

/// The backend's account flags (ircu2 `acc_flags`) go with the id: in the introduction for a login before
/// registration (`account:id:flags`, `s_user.c` 1360-1366), in the `UserAccount` for one after (`AC <user> <account>
/// <id> <flags>`). Clients see none of them; the replicated user holds them.
#[test]
fn the_backend_account_flags_are_replicated() {
    let mut h = H::ready();
    let a = open(&mut h, 1);
    login_with_meta(&mut h, a, "alice", 4242, 9, None);
    register(&mut h, a, "alice");
    let session = h.server.session_of(a).expect("registered");
    let user = &h.server.state().users[&session];
    assert_eq!(
        user.account_meta,
        ircu3_core::state::AccountMeta { id: 4242, flags: 9 }
    );
    let events = h.server.node().audit(0).events;
    assert!(
        events.iter().any(|e| matches!(
            &e.payload,
            ircu3_core::event::Payload::UserIntroduce {
                account_id: 4242,
                account_flags: 9,
                ..
            }
        )),
        "the introduction carries the id and flags"
    );

    let b = open(&mut h, 2);
    register(&mut h, b, "bob");
    login_with_meta(&mut h, b, "bob", 77, 3, None);
    let session = h.server.session_of(b).expect("registered");
    assert_eq!(
        h.server.state().users[&session].account_meta,
        ircu3_core::state::AccountMeta { id: 77, flags: 3 }
    );
}
