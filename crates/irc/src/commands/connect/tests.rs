//! CONNECT (`m_connect.c` `mo_connect`) and its notices, on a three-hub server (hub1) without links up. The dial
//! itself and the remote form: `crates/sim/tests/opers.rs`.

use crate::commands::tests::oper::*;

fn three_hubs() -> H {
    let node = node_cfg(3);
    let mut h = H::with(node, server_cfg());
    h.advance(20);
    h
}

#[test]
fn connect_numerics_and_notices() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    assert!(has(&h.ask(u, "CONNECT hub2"), " 481 user "));
    let o = h.oper(2, "op");
    assert_eq!(
        h.ask(o, "CONNECT"),
        vec![format!(":{S} 461 op CONNECT :Not enough parameters")]
    );
    assert_eq!(
        h.ask(o, "CONNECT hub9"),
        vec![format!(
            ":{S} NOTICE op :Connect: Host hub9 not listed in ircd.conf"
        )]
    );
    assert_eq!(
        h.ask(o, "CONNECT hub2 1 nowhere"),
        vec![format!(":{S} 402 op nowhere :No such server")]
    );
}

/// Operator classes: the scope must cover where the link is made: an operator scoped to hub1 may not CONNECT on hub2,
/// one scoped to hub2 may not CONNECT here.
#[test]
fn connect_needs_a_scope_covering_the_server() {
    let mut h = three_hubs();
    let l = h.client(3, "loc");
    assert!(has(&h.ask(l, "OPER local secret"), " 381 "));
    assert!(has(&h.ask(l, "CONNECT hub3 1 hub2"), " 481 loc "));
    let a = h.client(4, "far");
    assert!(has(&h.ask(a, "OPER away secret"), " 381 "));
    assert!(has(&h.ask(a, "CONNECT hub2"), " 481 far "));
}

/// CONNECT needs the class privilege `CONNECT`, here and for the remote form, and
/// the remote server checks it again (`connect_here` with a remote asker).
#[test]
fn connect_needs_the_connect_privilege() {
    let mut h = three_hubs();
    let helper = h.client(3, "helper");
    assert!(has(&h.ask(helper, "OPER helper secret"), " 381 "));
    assert!(has(&h.ask(helper, "CONNECT hub2"), " 481 helper "));
    assert!(has(&h.ask(helper, "CONNECT hub3 1 hub2"), " 481 helper "));
    // As the remote end of a CONNECT: an asker of another server whose class lacks CONNECT.
    let classes = ircu3_core::oper::default_oper_classes();
    let asker = |class: &str| crate::server::Asker {
        nick: "far".into(),
        session: None,
        oper: Some(
            ircu3_core::oper::OperGrant::Service {
                class: class.into(),
                scope: None,
            }
            .resolve(&classes),
        ),
        conn: None,
    };
    let denied = vec![crate::numeric::err_noprivileges(S, "far")];
    let lines =
        crate::commands::connect::connect_here(&mut h.server, &asker("helper"), "hub2", None);
    assert_eq!(lines, denied);
    let lines = crate::commands::connect::connect_here(&mut h.server, &asker("oper"), "hub2", None);
    assert_ne!(lines, denied);
}
