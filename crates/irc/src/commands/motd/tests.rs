//! `MOTD` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;

#[test]
fn motd_missing_is_422() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.ask(a, "MOTD"),
        vec![format!(":{S} 422 alice :MOTD File is missing")]
    );
}

#[test]
fn motd_lines() {
    let mut cfg = open_cfg();
    cfg.motd = Some(vec!["line one".into(), "line two".into()]);
    let mut h = H::ready_with(cfg);
    let (a, _) = h.client(1, "alice");
    let lines = h.ask(a, "MOTD");
    assert_eq!(codes(&lines), vec!["375", "372", "372", "376"]);
    assert!(has(&lines, "line one") && has(&lines, "line two"));
}

/// `m_motd.c` 119-121: the server form is `hunt_server_cmd` with `MustBeOper` = `HIS_REMOTE`.
#[test]
fn motd_server_form_follows_his_remote() {
    use crate::config::{HisConfig, ServerConfig};
    let mut h = H::ready_with(ServerConfig::new(S, "testnet"));
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.ask(a, "MOTD hub*"),
        vec![format!(
            ":{S} 481 alice :Permission Denied: Insufficient privileges"
        )]
    );
    h.server.set_his(HisConfig::off("testnet"));
    assert_eq!(
        h.ask(a, "MOTD hub*"),
        vec![format!(":{S} 422 alice :MOTD File is missing")]
    );
    assert_eq!(
        h.ask(a, "MOTD nowhere"),
        vec![format!(":{S} 402 alice nowhere :No such server")]
    );
}
