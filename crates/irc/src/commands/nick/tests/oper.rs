//! `NICK` tests on the `oper` harness: the network's nick jupes (IRCu's `Jupe { nick }` blocks, network-wide in the
//! signed config). `m_nick.c` `m_nick` 184-191 answers `ERR_NICKNAMEINUSE` for a juped nick (`hash.c`
//! `isNickJuped` 350-361: exact, case-insensitive), to every local client, registered or not, operators included,
//! before any other check of the nick's holder; `s_conf.c` `rehash` 1134-1136 only clears and refills the table, so
//! a user already holding a newly juped nick keeps it.

use crate::commands::tests::oper::*;

/// `s_err.c` 901: `ERR_NICKNAMEINUSE` `"%s :Nickname is already in use."`.
fn in_use(target: &str, nick: &str) -> Vec<String> {
    vec![format!(
        ":{S} 433 {target} {nick} :Nickname is already in use."
    )]
}

#[test]
fn a_juped_nick_is_refused_at_registration() {
    let mut h = H::ready(server_cfg());
    h.set_nick_jupes(1, &["X", "Bot[1]"]);
    let c = h.open(1, "192.0.2.1", None);
    assert_eq!(h.ask(c, "NICK x"), in_use("*", "x"));
    assert_eq!(h.ask(c, "NICK bot{1}"), in_use("*", "bot{1}"));
    let lines = h.ask(c, "USER u 0 * :U");
    assert!(!has(&lines, " 001 "), "no nick yet: {lines:?}");
    h.register(c, "alice");
    assert!(h.server.session_of(c).is_some());
}

#[test]
fn a_juped_nick_is_refused_on_change_even_to_operators() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    let o = h.oper(2, "op");
    h.set_nick_jupes(1, &["X"]);
    assert_eq!(h.ask(u, "NICK X"), in_use("user", "X"));
    assert_eq!(h.ask(o, "NICK x"), in_use("op", "x"), "no exemption");
    assert!(has(&h.ask(u, "NICK Xy"), " NICK Xy"));
}

/// A user holding a nick when it is juped keeps it (IRCu does not kill on rehash); `NICK` to it again is refused, as
/// IRCu checks the jupe before seeing that the nick is the user's own. A later config without it frees the nick.
#[test]
fn holders_keep_a_newly_juped_nick_and_later_configs_free_it() {
    let mut h = H::ready(server_cfg());
    let x = h.client(1, "X");
    h.set_nick_jupes(1, &["x", "Free"]);
    let session = h.server.session_of(x).expect("still registered");
    assert_eq!(h.server.state().users[&session].nick, "X");
    assert_eq!(h.ask(x, "NICK X"), in_use("X", "X"));
    let y = h.open(2, "192.0.2.2", None);
    assert_eq!(h.ask(y, "NICK free"), in_use("*", "free"));
    h.set_nick_jupes(2, &[]);
    h.register(y, "free");
}

/// `STATS J` (`s_stats.c` 625-627 `stats_nickjupes`, `hash.c` 419-425): one `RPL_STATSJLINE` (`s_err.c` 479, `"J
/// %s"`) per nick jupe, operators only by default (`STAT_FLAG_OPERFEAT`, `HIS_STATS_J`).
#[test]
fn stats_j_lists_the_nick_jupes() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    let o = h.oper(2, "op");
    assert_eq!(
        h.ask(o, "STATS J"),
        vec![format!(":{S} 219 op J :End of /STATS report")]
    );
    h.set_nick_jupes(1, &["X", "Bot[1]"]);
    assert_eq!(
        h.ask(o, "STATS J"),
        vec![
            format!(":{S} 222 op J X"),
            format!(":{S} 222 op J Bot[1]"),
            format!(":{S} 219 op J :End of /STATS report"),
        ]
    );
    assert_eq!(
        h.ask(o, "STATS jupes"),
        vec![
            format!(":{S} 222 op J X"),
            format!(":{S} 222 op J Bot[1]"),
            format!(":{S} 219 op jupes :End of /STATS report"),
        ],
        "by its long name"
    );
    assert_eq!(
        h.ask(u, "STATS J"),
        vec![format!(
            ":{S} 481 user :Permission Denied: Insufficient privileges"
        )]
    );
}
