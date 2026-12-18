//! `MODE` tests on the `user` harness.

use crate::commands::tests::user::*;

#[test]
fn user_mode_query_and_invisible_toggle() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.send(a, "MODE alice");
    assert_eq!(h.take(a), vec![format!(":{S} 221 alice +")]);
    h.send(a, "MODE ALICE +i");
    assert_eq!(
        h.take(a),
        vec![":alice!alice@192.0.2.1 MODE alice :+i".to_string()]
    );
    let me = h.server.session_of(a).expect("session");
    assert!(h.server.state().users[&me].invisible, "replicated state");
    h.send(a, "MODE alice");
    assert_eq!(h.take(a), vec![format!(":{S} 221 alice +i")]);
    // No change, no echo.
    h.send(a, "MODE alice +i");
    assert_eq!(h.take(a), Vec::<String>::new());
    h.send(a, "MODE alice -i");
    assert_eq!(
        h.take(a),
        vec![":alice!alice@192.0.2.1 MODE alice :-i".to_string()]
    );
    h.send(a, "MODE alice");
    assert_eq!(h.take(a), vec![format!(":{S} 221 alice +")]);
}

#[test]
fn user_mode_of_others_is_502_and_unknown_nick_403() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.client(2, "bob");
    h.send(a, "MODE bob +i");
    assert_eq!(
        h.take(a),
        vec![format!(":{S} 502 alice :Cant change mode for other users")]
    );
    h.send(a, "MODE bob");
    assert!(has(&h.take(a), " 502 alice "));
    h.send(a, "MODE nobody +i");
    assert_eq!(
        h.take(a),
        vec![format!(":{S} 403 alice nobody :No such channel")]
    );
    h.send(a, "MODE");
    assert_eq!(
        h.take(a),
        vec![format!(":{S} 461 alice MODE :Not enough parameters")]
    );
}

#[test]
fn umode_change_strings() {
    let set = |s: &str| crate::oper::Umodes {
        invisible: s.contains('i'),
        ..crate::oper::Umodes::default()
    };
    assert_eq!(crate::oper::umode_change(&set(""), &set("i")), "+i");
    assert_eq!(crate::oper::umode_change(&set("i"), &set("")), "-i");
    assert_eq!(crate::oper::umode_change(&set("i"), &set("i")), "");
}
