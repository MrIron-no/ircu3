//! SET, GET and RESET (`ircd_features.c` `feature_set`, `feature_get`, `feature_reset`).

use crate::commands::tests::oper::*;

/// The test opers plus `setter`/`secret`, an operator of the default `admin` class (which holds `PRIV_SET`).
fn cfg() -> crate::config::ServerConfig {
    let mut cfg = server_cfg();
    let mut setter = block("setter", "secret", &["*@*"]);
    setter.class = "admin".into();
    cfg.opers.push(setter);
    cfg
}

#[test]
fn get_shows_local_and_network_features() {
    let mut h = H::ready(cfg());
    let u = h.client(1, "user");
    assert!(has(&h.ask(u, "GET HIS_TRACE"), " 481 user "));
    let o = h.oper(2, "op");
    assert_eq!(
        h.ask(o, "GET HIS_TRACE"),
        vec![format!(":{S} 284 op :Boolean value of HIS_TRACE: TRUE")]
    );
    assert_eq!(
        h.ask(o, "GET HIS_SERVERNAME"),
        vec![format!(
            ":{S} 284 op :String value of HIS_SERVERNAME: *.testnet"
        )]
    );
    assert_eq!(
        h.ask(o, "GET HIS_URLSERVERS"),
        vec![format!(
            ":{S} 284 op :String value for HIS_URLSERVERS not set"
        )]
    );
    assert_eq!(
        h.ask(o, "GET HIS_STATS_u"),
        vec![format!(":{S} 284 op :Boolean value of HIS_STATS_u: FALSE")]
    );
    assert_eq!(
        h.ask(o, "GET HOST_HIDING"),
        vec![format!(":{S} 284 op :Boolean value of HOST_HIDING: TRUE")]
    );
    assert_eq!(
        h.ask(o, "GET his_trace"),
        vec![format!(":{S} 493 op his_trace :No such feature")]
    );
    assert_eq!(
        h.ask(o, "GET"),
        vec![format!(":{S} 461 op GET :Not enough parameters")]
    );
}

#[test]
fn set_needs_priv_set_and_follows_feature_set() {
    let mut h = H::ready(cfg());
    let o = h.oper(1, "op");
    assert!(has(&h.ask(o, "SET HIS_TRACE FALSE"), " 481 op "));
    let s = h.client(2, "setter");
    assert!(has(&h.ask(s, "OPER setter secret"), " 381 "));
    assert_eq!(
        h.ask(s, "SET HIS_TRACE of"),
        vec![format!(
            ":{S} 284 setter :Boolean value of HIS_TRACE: FALSE"
        )]
    );
    assert!(!h.server.config().his.trace);
    assert_eq!(
        h.ask(s, "SET HIS_TRACE y"),
        vec![format!(":{S} 284 setter :Boolean value of HIS_TRACE: TRUE")]
    );
    assert_eq!(
        h.ask(s, "SET HIS_TRACE maybe"),
        vec![format!(
            ":{S} 494 setter maybe :Bad value for feature HIS_TRACE"
        )]
    );
    // `o` alone is ambiguous between ON and OFF: IRCu needs two letters.
    assert!(has(&h.ask(s, "SET HIS_TRACE o"), " 494 "));
    h.ask(s, "SET HIS_STATS_u TRUE");
    assert!(h.server.config().his.stats.hides('u'));
    h.ask(s, "SET HIS_SERVERNAME *.example");
    assert_eq!(h.server.config().his.servername, "*.example");
    // SET without a value and RESET restore IRCu's default.
    h.ask(s, "SET HIS_SERVERNAME");
    assert_eq!(h.server.config().his.servername, "*.testnet");
    assert_eq!(
        h.ask(s, "RESET HIS_STATS_u"),
        vec![format!(
            ":{S} 284 setter :Boolean value of HIS_STATS_u: FALSE"
        )]
    );
    assert_eq!(
        h.ask(s, "SET"),
        vec![format!(":{S} 461 setter SET :Not enough parameters")]
    );
    assert_eq!(
        h.ask(s, "RESET"),
        vec![format!(":{S} 461 setter RESET :Not enough parameters")]
    );
    assert_eq!(
        h.ask(s, "SET NOPE 1"),
        vec![format!(":{S} 493 setter NOPE :No such feature")]
    );
    let lines = h.ask(s, "SET HOST_HIDING FALSE");
    assert!(
        has(&lines, "HOST_HIDING comes from the signed network config"),
        "{lines:?}"
    );
    assert!(has(
        &lines,
        " 284 setter :Boolean value of HOST_HIDING: TRUE"
    ));
}
