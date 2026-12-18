//! `WALLOPS` tests, on the `oper` harness ([`crate::commands::tests::oper`]).

use crate::commands::tests::oper::*;

#[test]
fn wallops_reach_local_operators_with_w() {
    let mut h = H::ready(server_cfg());
    let a = h.oper(1, "alice");
    let b = h.oper(2, "bob");
    let c = h.client(3, "carol");
    h.ask(c, "MODE carol +w");
    h.ask(b, "MODE bob -w");
    h.take(a);
    let lines = h.ask(a, "WALLOPS :hello opers");
    assert_eq!(
        lines,
        vec![":alice!alice@192.0.2.1 WALLOPS :* hello opers".to_string()]
    );
    assert!(h.take(b).is_empty(), "bob is -w");
    assert!(h.take(c).is_empty(), "HIS_WALLOPS: carol is no operator");
    assert_eq!(
        h.ask(c, "WALLOPS :hi"),
        vec![format!(
            ":{S} 481 carol :Permission Denied: Insufficient privileges"
        )]
    );
    assert_eq!(
        h.ask(a, "WALLOPS"),
        vec![format!(":{S} 461 alice WALLOPS :Not enough parameters")]
    );
}

/// The broadcast (`MsgKind::Wallops`) comes back from the node and is delivered the same way.
#[test]
fn wallops_at_v6_go_through_the_mesh_broadcast() {
    let mut h = H::ready(server_cfg());
    let a = h.oper(1, "alice");
    let c = h.client(3, "carol");
    h.ask(c, "MODE carol +w");
    h.take(a);
    assert_eq!(
        h.ask(a, "WALLOPS :hello opers"),
        vec![":alice!alice@192.0.2.1 WALLOPS :* hello opers".to_string()]
    );
    assert!(h.take(c).is_empty(), "HIS_WALLOPS: carol is no operator");
    let mut cfg = server_cfg();
    cfg.his.wallops = false;
    let mut h = H::ready(cfg);
    let a = h.oper(1, "alice");
    let c = h.client(3, "carol");
    h.ask(c, "MODE carol +w");
    h.send(a, "WALLOPS :to all");
    assert_eq!(
        h.take(c),
        vec![":alice!alice@192.0.2.1 WALLOPS :* to all".to_string()]
    );
}

/// A hidden sender (`+x` with an account) shows its hidden host in the prefix (`sendwallto_group_butone`'s
/// `%C`).
#[test]
fn a_hidden_sender_shows_its_hidden_host() {
    let mut cfg = server_cfg();
    cfg.his.wallops = false;
    let mut h = H::ready(cfg);
    let a = h.oper(1, "alice");
    h.hide_host(a, "Alice");
    let c = h.client(3, "carol");
    h.ask(c, "MODE carol +w");
    h.send(a, "WALLOPS :to all");
    assert_eq!(
        h.take(c),
        vec![":alice!alice@Alice.users.undernet.org WALLOPS :* to all".to_string()]
    );
}
