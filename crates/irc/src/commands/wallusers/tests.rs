//! `WALLUSERS` tests (`m_wallusers.c`), on the `oper` harness ([`crate::commands::tests::oper`]).

use crate::commands::tests::oper::*;

#[test]
fn wallusers_reach_every_plus_w_client() {
    let mut h = H::ready(server_cfg());
    let a = h.oper(1, "alice");
    let c = h.client(2, "carol");
    let d = h.client(3, "dave");
    h.ask(c, "MODE carol +w");
    h.take(a);
    assert_eq!(
        h.ask(a, "WALLUSERS :hello all"),
        vec![":alice!alice@192.0.2.1 WALLOPS :$ hello all".to_string()]
    );
    assert_eq!(
        h.take(c),
        vec![":alice!alice@192.0.2.1 WALLOPS :$ hello all".to_string()]
    );
    assert!(h.take(d).is_empty(), "dave is -w");
    assert_eq!(
        h.ask(d, "WALLUSERS :x"),
        vec![format!(
            ":{S} 481 dave :Permission Denied: Insufficient privileges"
        )]
    );
    assert_eq!(
        h.ask(a, "WALLUSERS"),
        vec![format!(":{S} 461 alice WALLUSERS :Not enough parameters")]
    );
}
