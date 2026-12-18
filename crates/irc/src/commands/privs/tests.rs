//! PRIVS (`m_privs.c`): operator-only, `270` per user with IRCu's `privtab` names, `401` for unknown nicks.

use ircu3_core::privs::Priv;

use crate::commands::tests::oper::{ADMIN, H, S, has, server_cfg};

#[test]
fn non_operators_get_481() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    assert_eq!(
        h.ask(u, "PRIVS"),
        vec![format!(
            ":{S} 481 user :Permission Denied: Insufficient privileges"
        )]
    );
}

/// Operator classes: PRIVS shows the class's privileges (the default `oper` class: IRCu's `privs_global` without the
/// retired privileges), the same for a scoped entry of the class; a non-operator has none.
#[test]
fn operators_have_their_class_privileges() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    let global = "CHAN_LIMIT SHOW_INVIS SHOW_ALL_INVIS UNLIMIT_QUERY KILL REHASH RESTART DIE GLINE JUPE OPMODE \
                  WHOX SEE_CHAN DISPLAY SEE_OPERS WIDE_GLINE LIST_CHAN FORCE_OPMODE SQUIT CONNECT CLOSE";
    assert_eq!(h.ask(o, "PRIVS"), vec![format!(":{S} 270 op op :{global}")]);
    let l = h.client(2, "loc");
    assert!(has(&h.ask(l, "OPER local secret"), " 381 "));
    assert_eq!(
        h.ask(o, "PRIVS loc"),
        vec![format!(":{S} 270 op loc :{global}")],
        "scope does not change the privileges"
    );
    let u = h.client(3, "user");
    let lines = h.ask(o, "PRIVS user nobody");
    assert_eq!(
        lines,
        vec![
            format!(":{S} 270 op user :"),
            format!(":{S} 401 op nobody :No such nick"),
        ]
    );
    let _ = u;
}

/// Operator classes: privileges are resolved live: a signed config that edits the class changes PRIVS (and what the
/// operator may do) without a new OPER; one that removes the class de-opers an OPER grant (`MODE -o` from the
/// server).
#[test]
fn a_class_edit_takes_effect_without_reoper() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    let mut config = h
        .server
        .node()
        .network()
        .to_net_config(1, ircu3_core::netconfig::public_key(&ADMIN));
    let oper = config
        .oper_classes
        .iter_mut()
        .find(|c| c.name == "oper")
        .expect("default class");
    oper.privs = [Priv::Kill, Priv::Rehash].into_iter().collect();
    h.propose(config.clone());
    assert_eq!(
        h.ask(o, "PRIVS"),
        vec![format!(":{S} 270 op op :KILL REHASH DISPLAY")]
    );
    assert!(h.server.is_oper(o));
    config.version = 2;
    config.oper_classes.retain(|c| c.name != "oper");
    h.take(o);
    h.propose(config);
    let lines = h.take(o);
    assert!(has(&lines, &format!(":{S} MODE op :-o")), "{lines:?}");
    assert!(!h.server.is_oper(o));
    assert!(h.ask(o, "PRIVS").iter().any(|l| l.contains(" 481 ")));
}
