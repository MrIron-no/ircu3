//! `OPER` tests, on the `oper` harness ([`crate::commands::tests::oper`]).

use crate::commands::tests::oper::*;
use crate::server::Server;

#[test]
fn oper_success_sets_the_operator_modes_and_says_so() {
    let mut h = H::ready(server_cfg());
    let a = h.client(1, "alice");
    let lines = h.ask(a, "OPER admin secret");
    assert_eq!(
        lines,
        vec![
            ":alice!alice@192.0.2.1 MODE alice :+owsg".to_string(),
            format!(":{S} 381 alice :You are now an IRC Operator"),
            format!(":{S} NOTICE alice :*** You are an operator of class oper (scope: network)"),
            format!(":{S} NOTICE * :*** Notice -- alice (alice@192.0.2.1) is now operator"),
        ]
    );
    assert!(h.server.is_oper(a));
    assert_eq!(
        h.ask(a, "MODE alice"),
        vec![format!(":{S} 221 alice +owsg")]
    );
    // Already an operator: 381 alone (IRCu's `mo_oper`).
    assert_eq!(
        h.ask(a, "OPER"),
        vec![format!(":{S} 381 alice :You are now an IRC Operator")]
    );
}

/// `OPER`'s `+w` and `+g` reach the replicated state, as IRCu's `mo_oper` sends them to the network; `+s` does not.
#[test]
fn oper_replicates_wallops_and_debug() {
    let mut h = H::ready(server_cfg());
    let a = h.client(1, "alice");
    h.ask(a, "OPER admin secret");
    let session = h.server.session_of(a).expect("session");
    let user = h.server.state().users.get(&session).expect("user");
    assert!(user.oper.is_some());
    assert!(user.umodes.wallops, "+w");
    assert!(user.umodes.debug, "+g");
}

#[test]
fn commands_after_oper_wait_for_its_check() {
    let mut h = H::ready(server_cfg());
    let a = h.client(1, "alice");
    let lines = h.ask(a, "OPER admin secret\r\nMODE alice +s 1024\r\nMODE alice");
    assert_eq!(
        lines,
        vec![
            ":alice!alice@192.0.2.1 MODE alice :+owsg".to_string(),
            format!(":{S} 381 alice :You are now an IRC Operator"),
            format!(":{S} NOTICE alice :*** You are an operator of class oper (scope: network)"),
            format!(":{S} NOTICE * :*** Notice -- alice (alice@192.0.2.1) is now operator"),
            format!(":{S} 008 alice 1024 :: Server notice mask (0x400)"),
            format!(":{S} 221 alice +owsg"),
            format!(":{S} 008 alice 1024 :: Server notice mask (0x400)"),
        ]
    );
}

/// The ircu3 `… is no longer operator <server>` notice (`SNO_REMOTECONNEXIT`, opt-in) names a hidden operator (`+x`
/// with an account) by its hidden host.
#[test]
fn operator_status_notices_show_the_hidden_host() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    h.hide_host(o, "Op");
    // `SNO_REMOTECONNEXIT` is operator-only: another operator hears of it, the one losing `+o` no longer does.
    let w = h.oper(2, "watch");
    h.ask(w, "MODE watch +s +524288");
    h.ask(o, "MODE op -o");
    let n = notices(&h.take(w));
    assert!(
        n.contains(&format!(
            "op (op@Op.users.undernet.org) is no longer operator <{S}>"
        )),
        "{n:?}"
    );
    assert!(!n.iter().any(|l| l.contains("192.0.2.1")), "{n:?}");
}

/// Operator classes: a scoped entry gives `+o` like any other (there is no `+O`); the class notice names its scope.
#[test]
fn a_scoped_entry_gives_plus_o_and_names_its_scope() {
    let mut h = H::ready(server_cfg());
    let a = h.client(1, "alice");
    let lines = h.ask(a, "OPER LOCAL secret");
    assert_eq!(lines[0], ":alice!alice@192.0.2.1 MODE alice :+owsg");
    assert!(
        has(
            &lines,
            "*** You are an operator of class oper (scope: hub1)"
        ),
        "{lines:?}"
    );
    assert!(has(&lines, "is now operator"), "{lines:?}");
    assert_eq!(
        h.ask(a, "MODE alice"),
        vec![format!(":{S} 221 alice +owsg")]
    );
}

/// An entry whose class the network config does not define (or whose scope names no member) refuses the OPER
/// (`491`) and tells the operators why.
#[test]
fn an_entry_of_an_unknown_class_is_refused() {
    let mut cfg = server_cfg();
    let mut ghost = block("ghost", "secret", &["*@*"]);
    ghost.class = "nope".into();
    let mut far = block("far", "secret", &["*@*"]);
    far.scope = Some(vec!["hub9".into()]);
    cfg.opers.extend([ghost, far]);
    let mut h = H::ready(cfg);
    let op = h.oper(1, "op");
    h.ask(op, "MODE op +s +8192");
    let a = h.client(2, "alice");
    h.take(op);
    for (entry, why) in [
        ("ghost", "operator class nope is not defined"),
        ("far", "scope hub9 names no member"),
    ] {
        assert_eq!(
            h.ask(a, &format!("OPER {entry} secret")),
            vec![format!(":{S} 491 alice :No Operator block for your host")]
        );
        let seen = notices(&h.take(op));
        assert!(
            seen.contains(&format!(
                "Operator grant for alice (alice@192.0.2.2) refused: {why}"
            )),
            "{seen:?}"
        );
        assert!(!h.server.is_oper(a));
    }
}

#[test]
fn oper_failures_answer_and_notify_operators() {
    let mut h = H::ready(server_cfg());
    let op = h.oper(1, "op");
    // `SNO_OLDREALOP` is not in the operator default.
    h.ask(op, "MODE op +s +8192");
    let a = h.client(2, "alice");
    h.take(op);
    assert_eq!(
        h.ask(a, "OPER admin wrong"),
        vec![format!(":{S} 464 alice :Password Incorrect")]
    );
    assert_eq!(
        h.ask(a, "OPER nobody secret"),
        vec![format!(":{S} 491 alice :No Operator block for your host")]
    );
    assert_eq!(
        h.ask(a, "OPER admin"),
        vec![format!(":{S} 461 alice OPER :Not enough parameters")]
    );
    assert!(!h.server.is_oper(a));
    // A third failure would close alice's connection (`crate::authfail`): bob goes on.
    let b = h.client(3, "bob");
    assert_eq!(
        h.ask(b, "OPER lan secret"),
        vec![format!(":{S} 491 bob :No Operator block for your host")],
        "host outside the block's CIDR"
    );
    assert_eq!(
        h.ask(b, "OPER tls secret"),
        vec![format!(
            ":{S} 532 bob :TLS certificate fingerprint did not match"
        )]
    );
    let mut expected = vec!["Failed OPER attempt by alice (alice@192.0.2.2)".to_string(); 2];
    expected.extend(vec![
        "Failed OPER attempt by bob (bob@192.0.2.3)".to_string();
        2
    ]);
    assert_eq!(notices(&h.take(op)), expected, "the 461 is no attempt");
}

#[test]
fn oper_matches_cidr_hosts_and_certificates() {
    let mut h = H::ready(server_cfg());
    let a = h.open(1, "198.51.100.9", None);
    h.register(a, "alice");
    assert!(has(&h.ask(a, "OPER lan secret"), " 381 "));
    let fp = "AB".repeat(32);
    let b = h.open(2, "192.0.2.2", Some(&fp));
    h.register(b, "bob");
    // The certificate is a second factor: the password is still checked.
    assert!(has(&h.ask(b, "OPER tls wrong"), " 464 "));
    assert!(
        has(&h.ask(b, "OPER tls secret"), " 381 "),
        "case-insensitive"
    );
}

#[test]
fn oper_status_survives_a_handover() {
    let mut h = H::ready(server_cfg());
    let a = h.oper(1, "alice");
    h.ask(a, "MODE alice +s +16384");
    let blob = crate::handover::encode(&h.server).expect("encode");
    let decoded: Server = crate::handover::decode(&blob).expect("decode");
    let node_cfg = h.server.node().config().clone();
    let cfg = h.server.config().clone();
    h.server = Server::restore(decoded, node_cfg, cfg).expect("restore");
    assert!(h.server.is_oper(a));
    assert_eq!(
        h.ask(a, "MODE alice"),
        vec![
            format!(":{S} 221 alice +owsg"),
            format!(":{S} 008 alice 22285 :: Server notice mask (0x570d)"),
        ]
    );
}
