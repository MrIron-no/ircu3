//! `ADMIN` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;
use crate::config::AdminInfo;

#[test]
fn admin_shows_the_admin_block() {
    let mut cfg = open_cfg();
    cfg.admin = AdminInfo {
        location1: "Testnet hub 1".into(),
        location2: "Somewhere".into(),
        contact: "admin@testnet.example".into(),
    };
    let mut h = H::ready_with(cfg);
    let (a, _) = h.client(1, "alice");
    let want = vec![
        format!(":{S} 256 alice :Administrative info about {S}"),
        format!(":{S} 257 alice :Testnet hub 1"),
        format!(":{S} 258 alice :Somewhere"),
        format!(":{S} 259 alice :admin@testnet.example"),
    ];
    assert_eq!(h.ask(a, "ADMIN"), want);
    assert_eq!(h.ask(a, "ADMIN hub1.*"), want);
    assert_eq!(
        h.ask(a, "ADMIN hub2.testnet"),
        vec![format!(
            ":{S} 481 alice :Permission Denied: Insufficient privileges"
        )]
    );
}
