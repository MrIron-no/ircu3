//! SQUIT (`m_squit.c` `mo_squit`): the numerics here; the link drop and hold-down over a mesh in
//! `crates/sim/tests/opers.rs`.

use crate::commands::tests::oper::*;

#[test]
fn squit_numerics() {
    let mut h = H::with(node_cfg(3), server_cfg());
    h.advance(20);
    let u = h.client(1, "user");
    assert!(has(&h.ask(u, "SQUIT hub2"), " 481 user "));
    let o = h.oper(2, "op");
    assert_eq!(
        h.ask(o, "SQUIT"),
        vec![format!(":{S} 461 op SQUIT :Not enough parameters")]
    );
    assert_eq!(
        h.ask(o, "SQUIT nowhere"),
        vec![format!(":{S} 402 op nowhere :No such server")]
    );
    assert_eq!(
        h.ask(o, &format!("SQUIT {S}")),
        vec![format!(":{S} 402 op {S} :No such server")]
    );
    // Operator classes: the scope must cover this server (the link dropped is this server's).
    let l = h.client(3, "far");
    assert!(has(&h.ask(l, "OPER away secret"), " 381 "));
    assert!(has(&h.ask(l, "SQUIT hub2"), " 481 far "));
}

/// SQUIT needs the class privilege `SQUIT`, not only operator status and scope: a
/// `helper` (seeing, not acting) cannot partition the mesh.
#[test]
fn squit_needs_the_squit_privilege() {
    let mut h = H::with(node_cfg(3), server_cfg());
    h.advance(20);
    let helper = h.client(1, "helper");
    assert!(has(&h.ask(helper, "OPER helper secret"), " 381 "));
    assert_eq!(
        h.ask(helper, "SQUIT hub2"),
        vec![format!(
            ":{S} 481 helper :Permission Denied: Insufficient privileges"
        )]
    );
    let o = h.oper(2, "op");
    assert!(
        !has(&h.ask(o, "SQUIT hub2"), " 481 "),
        "class oper holds SQUIT"
    );
}
