//! CLEARMODE (`m_clearmode.c` `mo_clearmode`) on one server.

use crate::commands::tests::oper::*;

#[test]
fn clearmode_needs_config_opercmds_and_a_channel() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    assert_eq!(
        h.ask(o, "CLEARMODE #c"),
        vec![format!(":{S} 517 op CLEARMODE :Command disabled.")]
    );
    let mut cfg = server_cfg();
    cfg.config_opercmds = true;
    let mut h = H::ready(cfg);
    let o = h.oper(1, "op");
    assert_eq!(
        h.ask(o, "CLEARMODE"),
        vec![format!(":{S} 461 op CLEARMODE :Not enough parameters")]
    );
    assert_eq!(
        h.ask(o, "CLEARMODE nochan"),
        vec![format!(":{S} 403 op nochan :No such channel")]
    );
}

#[test]
fn clearmode_clears_the_default_letters() {
    let mut cfg = server_cfg();
    cfg.config_opercmds = true;
    let mut h = H::ready_opmode(cfg);
    let o = h.oper(1, "op");
    let u = h.client(2, "user");
    h.ask(u, "JOIN #c");
    h.ask(u, "MODE #c +mik key");
    h.take(u);
    // The issuer gets the `HACK(4)` notice, as in IRCu.
    let lines = h.ask(o, "CLEARMODE #c");
    assert!(lines.iter().all(|l| l.contains("HACK(4):")), "{lines:?}");
    let lines = h.take(u);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with(":*.testnet MODE #c -"), "{lines:?}");
    let chan = &h.server.state().channels["#c"];
    assert!(!chan.modes.moderated && !chan.modes.invite_only && chan.modes.key.is_none());
    assert!(!chan.members.values().any(|m| m.op), "ops cleared");
    // Only the letters asked for.
    h.ask(o, "OPMODE #c +mt");
    h.ask(o, "CLEARMODE #c t");
    let chan = &h.server.state().channels["#c"];
    assert!(chan.modes.moderated && !chan.modes.topic_ops);
}

/// CLEARMODE is not behind `features.opmode`; like OPMODE it needs `OPMODE` with a network-wide scope:
/// an operator scoped to hub1 is refused.
#[test]
fn clearmode_needs_a_network_wide_scope() {
    let mut cfg = server_cfg();
    cfg.config_opercmds = true;
    let mut h = H::ready(cfg);
    let u = h.client(2, "user");
    h.ask(u, "JOIN #c");
    h.ask(u, "MODE #c +m");
    let l = h.client(3, "loc");
    assert!(has(&h.ask(l, "OPER local secret"), " 381 "));
    assert_eq!(
        h.ask(l, "CLEARMODE #c m"),
        vec![format!(
            ":{S} 481 loc :Permission Denied: Insufficient privileges"
        )]
    );
    let o = h.oper(1, "op");
    let lines = h.ask(o, "CLEARMODE #c m");
    assert!(lines.iter().all(|l| l.contains("HACK(4):")), "{lines:?}");
    assert!(!h.server.state().channels["#c"].modes.moderated);
}
