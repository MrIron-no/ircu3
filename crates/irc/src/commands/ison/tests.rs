//! `ISON` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;

#[test]
fn ison_lists_online_nicks_in_state_form() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.client(2, "Bob");
    assert_eq!(
        h.ask(a, "ISON alice nobody BOB"),
        vec![format!(":{S} 303 alice :alice Bob ")]
    );
    assert_eq!(
        h.ask(a, "ISON :alice bob nobody"),
        vec![format!(":{S} 303 alice :alice Bob ")]
    );
    assert_eq!(h.ask(a, "ISON nobody"), vec![format!(":{S} 303 alice :")]);
}
