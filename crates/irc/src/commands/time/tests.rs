//! `TIME` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;
use crate::config::{HisConfig, ServerConfig};

#[test]
fn time_answers_391_and_remote_forms_follow_his() {
    let mut h = H::ready_with(ServerConfig::new(S, "testnet"));
    let (a, _) = h.client(1, "alice");
    h.advance(h.now_ms + 3_000);
    let now = T0_SECS + h.now_ms / 1000;
    let want = vec![format!(
        ":{S} 391 alice {S} {now} 0 :Thursday January 1 2026 -- 00:00 +00:00"
    )];
    assert_eq!(h.ask(a, "TIME"), want);
    // HIS_REMOTE: any server form is operator-only.
    assert_eq!(
        h.ask(a, &format!("TIME {S}")),
        vec![format!(
            ":{S} 481 alice :Permission Denied: Insufficient privileges"
        )]
    );
    h.server.set_his(HisConfig::off("testnet"));
    assert_eq!(h.ask(a, &format!("TIME {S}")), want);
    assert_eq!(h.ask(a, "TIME alice"), want, "a nick names its server");
    assert_eq!(h.ask(a, "TIME hub*"), want);
    assert_eq!(
        h.ask(a, "TIME nowhere"),
        vec![format!(":{S} 402 alice nowhere :No such server")]
    );
}
