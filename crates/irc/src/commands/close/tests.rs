//! CLOSE (`m_close.c`, `net_close_unregistered_connections`).

use crate::commands::tests::oper::*;

#[test]
fn close_ends_unregistered_connections() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    assert!(has(&h.ask(u, "CLOSE"), " 481 user "));
    let o = h.oper(2, "op");
    let a = h.open(3, "192.0.2.3", None);
    let b = h.open(4, "192.0.2.4", None);
    h.send(b, "NICK pending");
    assert_eq!(
        h.ask(o, "CLOSE"),
        vec![
            format!(":{S} 362 op op :Operator enforced Close"),
            format!(":{S} 362 op op :Operator enforced Close"),
            format!(":{S} 363 op 2 :Connections Closed"),
        ]
    );
    assert!(has(&h.take(a), "ERROR :Closing Link: "));
    assert!(h.server.client(a).is_none() && h.server.client(b).is_none());
    assert!(h.server.client(u).is_some(), "registered clients stay");
    assert_eq!(
        h.ask(o, "CLOSE"),
        vec![format!(":{S} 363 op 0 :Connections Closed")]
    );
}

/// CLOSE needs the class privilege `CLOSE`.
#[test]
fn close_needs_the_close_privilege() {
    let mut h = H::ready(server_cfg());
    let helper = h.client(1, "helper");
    assert!(has(&h.ask(helper, "OPER helper secret"), " 381 "));
    let a = h.open(3, "192.0.2.3", None);
    assert_eq!(
        h.ask(helper, "CLOSE"),
        vec![format!(
            ":{S} 481 helper :Permission Denied: Insufficient privileges"
        )]
    );
    assert!(h.server.client(a).is_some(), "nothing closed");
}
