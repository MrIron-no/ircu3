//! `LINKS` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;

#[test]
fn links_lists_reachable_servers_with_uplink_and_hops() {
    let (mut h, _p, a) = with_dead_hub3();
    assert_eq!(
        h.ask(a, "LINKS"),
        vec![
            format!(":{S} 364 alice hub1.testnet hub1.testnet :0 ircu3 mesh server"),
            format!(":{S} 364 alice hub2.testnet hub1.testnet :1 ircu3 mesh server"),
            format!(":{S} 365 alice * :End of /LINKS list."),
        ]
    );
    assert_eq!(
        h.ask(a, "LINKS hub2*"),
        vec![
            format!(":{S} 364 alice hub2.testnet hub1.testnet :1 ircu3 mesh server"),
            format!(":{S} 365 alice hub2* :End of /LINKS list."),
        ]
    );
    // `LINKS <remote> <mask>` is operator-only (`m_links.c` 127-131: `hunt_server_cmd` with `MustBeOper` 1).
    assert_eq!(
        h.ask(a, "LINKS hub2.testnet hub1*"),
        vec![format!(
            ":{S} 481 alice :Permission Denied: Insufficient privileges"
        )]
    );
}

/// An operator's `LINKS <this server> <mask>` is answered here with the mask; an unknown server is `402`.
#[test]
fn links_remote_form_for_an_operator() {
    use crate::commands::tests::oper::{H as OperH, server_cfg};
    let mut h = OperH::ready(server_cfg());
    let o = h.oper(1, "op");
    let lines = h.ask(o, &format!("LINKS {S} hub1*"));
    assert_eq!(
        lines,
        vec![
            format!(":{S} 364 op {S} {S} :0 ircu3 mesh server"),
            format!(":{S} 365 op hub1* :End of /LINKS list."),
        ]
    );
    assert_eq!(
        h.ask(o, "LINKS nowhere.example *"),
        vec![format!(":{S} 402 op nowhere.example :No such server")]
    );
}
