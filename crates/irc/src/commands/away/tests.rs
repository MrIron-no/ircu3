//! `AWAY` tests, on the `user` harness ([`crate::commands::tests::user`]).

use crate::commands::tests::user::*;

#[test]
fn away_sets_and_clears_with_306_and_305() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let away = |h: &H| h.server.state().users[&sa].away.clone();
    h.send(a, "AWAY :gone fishing");
    assert_eq!(
        h.take(a),
        vec![format!(
            ":{S} 306 alice :You have been marked as being away"
        )]
    );
    assert_eq!(away(&h).as_deref(), Some("gone fishing"));
    h.send(a, "AWAY");
    assert_eq!(
        h.take(a),
        vec![format!(
            ":{S} 305 alice :You are no longer marked as being away"
        )]
    );
    assert_eq!(away(&h), None);
    h.send(a, "AWAY :x");
    h.send(a, "AWAY :");
    assert!(has(&h.take(a), " 305 alice "));
    assert_eq!(away(&h), None);
}

#[test]
fn away_message_is_cut_to_awaylen() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.send(a, &format!("AWAY :{}", "z".repeat(300)));
    assert_eq!(
        h.server.state().users[&sa].away.as_deref(),
        Some("z".repeat(160).as_str())
    );
}
