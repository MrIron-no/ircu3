//! JUPE (`m_jupe.c` `mo_jupe`, `jupe.c`) on one server: numerics, privileges, jupes of the network, the
//! removed local forms, listing by JUPE (not STATS J, which lists nick jupes), the mesh-member refusal and the
//! notices.

use crate::commands::tests::oper::*;
use crate::config::ServerConfig;

fn cfg() -> ServerConfig {
    let mut cfg = server_cfg();
    cfg.config_opercmds = true;
    cfg
}

#[test]
fn numerics_follow_mo_jupe() {
    let mut h = H::ready(cfg());
    let u = h.client(1, "user");
    assert_eq!(
        h.ask(u, "JUPE"),
        vec![format!(
            ":{S} 481 user :Permission Denied: Insufficient privileges"
        )],
        "msgtab: m_not_oper"
    );
    let o = h.oper(2, "op");
    let e = |code: &str, rest: &str| vec![format!(":{S} {code} op {rest}")];
    assert_eq!(h.ask(o, "JUPE"), e("283", ":End of Jupe List"));
    assert_eq!(
        h.ask(o, "JUPE evil.example"),
        e("514", "evil.example :No such jupe")
    );
    assert_eq!(
        h.ask(o, "JUPE +evil.example"),
        e("461", "JUPE :Not enough parameters")
    );
    assert_eq!(
        h.ask(o, "JUPE +evil.example nowhere 60 :x"),
        e("402", "nowhere :No such server")
    );
    assert_eq!(
        h.ask(o, "JUPE +evil.example * 0 :x"),
        e("515", "0 :Bad expire time")
    );
    assert_eq!(
        h.ask(o, "JUPE +evil.example * 604801 :x"),
        e("515", "604801 :Bad expire time")
    );
    let mut h = H::ready(server_cfg());
    let o = h.oper(2, "op");
    assert_eq!(
        h.ask(o, "JUPE +evil.example * 60 :x"),
        e("517", "JUPE :Command disabled.")
    );
}

/// A global jupe is replicated (`JupeSet`), listed by JUPE, (de)activated, and noticed (`SNO_NETWORK`) naming the
/// operator.
#[test]
fn global_jupes() {
    let mut h = H::ready(cfg());
    let o = h.oper(1, "op");
    let expire = T0 / 1000 + h.now_ms / 1000 + 3600;
    let lines = h.ask(o, "JUPE +evil.example * 3600 :go away");
    assert_eq!(
        notices(&lines),
        vec![format!(
            "op adding JUPE for evil.example, expiring at {expire}: go away"
        )],
        "jupe_add 152-159: the operator, by nick under HIS_SNOTICES"
    );
    assert_eq!(h.server.state().jupes.len(), 1);
    let row = format!(":{S} 282 op evil.example {expire} * + :go away");
    assert_eq!(
        h.ask(o, "JUPE evil.example"),
        vec![row.clone(), format!(":{S} 283 op :End of Jupe List")]
    );
    assert_eq!(
        h.ask(o, "JUPE"),
        vec![row, format!(":{S} 283 op :End of Jupe List")]
    );
    assert_eq!(
        h.ask(o, "STATS J"),
        vec![format!(":{S} 219 op J :End of /STATS report")],
        "STATS J lists nick jupes only (s_stats.c 625-627)"
    );
    let lines = h.ask(o, "JUPE -evil.example * 3600 :go away");
    assert_eq!(
        notices(&lines),
        vec![format!(
            "op deactivating JUPE for evil.example, expiring at {expire}: go away"
        )]
    );
    assert!(has(&h.ask(o, "JUPE"), " * - :go away"));
}

/// A mesh member cannot be juped: the node refuses it.
#[test]
fn mesh_members_cannot_be_juped() {
    let mut h = H::ready(cfg());
    let o = h.oper(1, "op");
    assert_eq!(
        h.ask(o, "JUPE +hub1 * 60 :no"),
        vec![format!(":{S} 437 op hub1 :cannot jupe a mesh member")]
    );
    assert_eq!(
        h.ask(o, &format!("JUPE +{S} * 60 :no")),
        vec![format!(":{S} 437 op {S} :cannot jupe a mesh member")]
    );
    assert!(h.server.state().jupes.is_empty());
}

/// The removed local forms (bans are network-wide): the three-parameter form (IRCu's
/// `parc == 4`) and a target server instead of `*` answer `481` after IRCu's parse (`517`, `461`, `402` first), and
/// set nothing; `*` needs `JUPE`.
#[test]
fn removed_local_forms_answer_481() {
    let denied = |nick: &str| {
        vec![format!(
            ":{S} 481 {nick} :Permission Denied: Insufficient privileges"
        )]
    };
    let mut h = H::ready(cfg());
    let o = h.oper(1, "op");
    for line in [
        "JUPE +evil.example 60 :here only".to_string(),
        "JUPE -evil.example 60 :x".to_string(),
        format!("JUPE +evil.example {S} 60 :x"),
        format!("JUPE -evil.example {S} 60 :x"),
        "JUPE +HUB1 60 :no".to_string(),
    ] {
        assert_eq!(h.ask(o, &line), denied("op"), "{line}");
    }
    assert_eq!(
        h.ask(o, "JUPE +evil.example nowhere 60 :x"),
        vec![format!(":{S} 402 op nowhere :No such server")]
    );
    assert!(h.server.state().jupes.is_empty(), "nothing set");
    assert_eq!(
        h.ask(o, "JUPE"),
        vec![format!(":{S} 283 op :End of Jupe List")]
    );
    let l = h.client(2, "lop");
    assert!(has(&h.ask(l, "OPER local secret"), " 381 "));
    assert_eq!(h.ask(l, "JUPE +evil.example 60 :x"), denied("lop"));
    assert_eq!(
        h.ask(l, "JUPE +evil.example * 60 :x"),
        denied("lop"),
        "a local operator lacks JUPE"
    );
    // Without CONFIG_OPERCMDS the parse stops at 517 first, as IRCu's.
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    assert_eq!(
        h.ask(o, "JUPE +evil.example 60 :x"),
        vec![format!(":{S} 517 op JUPE :Command disabled.")]
    );
}
