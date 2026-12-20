//! OPMODE (`m_opmode.c` `mo_opmode`) on one server.

use crate::commands::tests::oper::*;

fn cfg() -> crate::config::ServerConfig {
    let mut cfg = server_cfg();
    cfg.config_opercmds = true;
    cfg
}

/// The client OPMODE is an opt-in network feature: off (the default), it is an unknown
/// command for everyone, operators with `OPMODE` included.
#[test]
fn opmode_is_unknown_while_the_feature_is_off() {
    let mut h = H::ready(cfg());
    let o = h.oper(1, "op");
    let u = h.client(2, "user");
    h.ask(u, "JOIN #c");
    for (c, nick) in [(o, "op"), (u, "user")] {
        assert_eq!(
            h.ask(c, "OPMODE #c +m"),
            vec![format!(":{S} 421 {nick} OPMODE :Unknown command")]
        );
    }
    assert!(!h.server.state().channels["#c"].modes.moderated);
}

#[test]
fn opmode_is_disabled_without_config_opercmds() {
    let mut h = H::ready_opmode(server_cfg());
    let o = h.oper(1, "op");
    let u = h.client(2, "user");
    h.ask(u, "JOIN #c");
    assert_eq!(
        h.ask(o, "OPMODE #c +m"),
        vec![format!(":{S} 517 op OPMODE :Command disabled.")]
    );
    assert_eq!(
        h.ask(u, "OPMODE #c +m"),
        vec![format!(
            ":{S} 481 user :Permission Denied: Insufficient privileges"
        )]
    );
}

#[test]
fn opmode_numerics() {
    let mut h = H::ready_opmode(cfg());
    let o = h.oper(1, "op");
    assert_eq!(
        h.ask(o, "OPMODE #c"),
        vec![format!(":{S} 461 op OPMODE :Not enough parameters")]
    );
    assert_eq!(
        h.ask(o, "OPMODE #nowhere +m"),
        vec![format!(":{S} 403 op #nowhere :No such channel")]
    );
    let l = h.client(2, "loc");
    assert!(has(&h.ask(l, "OPER local secret"), " 381 "));
    // An operator with OPMODE but scoped to hub1: a channel is network-wide.
    assert_eq!(
        h.ask(l, "OPMODE #c +m"),
        vec![format!(
            ":{S} 481 loc :Permission Denied: Insufficient privileges"
        )]
    );
}

#[test]
fn opmode_changes_modes_shown_from_the_hidden_server() {
    let mut h = H::ready_opmode(cfg());
    let o = h.oper(1, "op");
    let u = h.client(2, "user");
    let w = h.client(3, "witness");
    h.ask(u, "JOIN #c");
    h.ask(w, "JOIN #c");
    h.take(u);
    let lines = h.ask(o, "OPMODE #c +mo witness");
    // The issuer gets the `HACK(4)` notice, as in IRCu.
    assert_eq!(hack_notices(&lines), 1, "{lines:?}");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(
        h.take(u),
        vec![":*.testnet MODE #c +mo witness".to_string()]
    );
    assert!(h.server.state().channels["#c"].modes.moderated);
    // Without HIS_MODEWHO the operator is named.
    let mut cfg = cfg();
    cfg.his.modewho = false;
    let mut h = H::ready_opmode(cfg);
    let o = h.oper(1, "op");
    let u = h.client(2, "user");
    h.ask(u, "JOIN #c");
    h.send(o, "OPMODE #c -o user");
    assert_eq!(
        h.take(u),
        vec![":op!op@192.0.2.1 MODE #c -o user".to_string()]
    );
}

/// OPMODE is not limited by IRCu's `MAXBANS` (`channel.c` 3076: not for `MODEBUF_DEST_OPMODE`): only the mesh's
/// ceiling (`LIST_CEILING`) limits it, so 150 bans are kept.
#[test]
fn opmode_bans_beyond_maxbans() {
    let masks: Vec<String> = (0..150).map(|i| format!("m{i}!*@*")).collect();
    let run = || {
        let mut h = H::ready_opmode(cfg());
        let o = h.oper(1, "op");
        let u = h.client(2, "user");
        h.ask(u, "JOIN #c");
        let mut answers = Vec::new();
        for chunk in masks.chunks(6) {
            let letters = "b".repeat(chunk.len());
            answers.extend(h.ask(o, &format!("OPMODE #c +{letters} {}", chunk.join(" "))));
        }
        (h.server.state().channels["#c"].bans.len(), answers)
    };
    let (kept, answers) = run();
    assert_eq!(kept, 150);
    assert!(answers.iter().all(|l| l.contains("HACK(4)")), "{answers:?}");
}

/// `OPMODE #c +b-b x x` on a ban that is set removes it, as in IRCu: `apply_ban` drops the `+b` (the equal ban
/// covers it) and the `-b` marks the ban removed, so `mode_process_bans` sends `-b x` alone.
#[test]
fn opmode_add_and_remove_of_a_set_ban_removes_it() {
    let mut h = H::ready_opmode(cfg());
    let o = h.oper(1, "op");
    let u = h.client(2, "user");
    h.ask(u, "JOIN #c");
    h.ask(u, "MODE #c +b bad!*@*");
    assert!(h.server.state().channels["#c"].bans.contains_key("bad!*@*"));
    h.take(u);
    h.ask(o, "OPMODE #c +b-b bad!*@* bad!*@*");
    assert!(h.server.state().channels["#c"].bans.is_empty());
    assert_eq!(h.take(u), vec![":*.testnet MODE #c -b bad!*@*".to_string()]);
}

/// The number of `HACK(4)` server notices among `lines`.
fn hack_notices(lines: &[String]) -> usize {
    lines.iter().filter(|l| l.contains("HACK(4):")).count()
}
