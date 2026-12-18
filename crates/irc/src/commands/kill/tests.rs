//! KILL (`m_kill.c` `mo_kill`) on one server: numerics, the victim's KILL/ERROR and close, the quit
//! others see, the `SNO_OPERKILL` notice. Across servers: `crates/sim/tests/opers.rs`.

use crate::commands::tests::oper::*;
use ircu3_core::event::UserModeChange;
use ircu3_node::io::{InjectOp, Input, RequestId};

use crate::config::HisConfig;
use crate::server::ServerInput;

#[test]
fn kill_numerics_follow_mo_kill() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    assert_eq!(
        h.ask(u, "KILL op :x"),
        vec![format!(
            ":{S} 481 user :Permission Denied: Insufficient privileges"
        )]
    );
    let o = h.oper(2, "op");
    assert_eq!(
        h.ask(o, "KILL user"),
        vec![format!(":{S} 461 op KILL :Not enough parameters")]
    );
    assert_eq!(
        h.ask(o, "KILL user :"),
        vec![format!(":{S} 461 op KILL :Not enough parameters")]
    );
    assert_eq!(
        h.ask(o, "KILL ghost :x"),
        vec![format!(":{S} 401 op ghost :No such nick")]
    );
    assert_eq!(
        h.ask(o, &format!("KILL {S} :x")),
        vec![format!(":{S} 483 op :You cant kill a server!")]
    );
}

#[test]
fn a_kill_closes_the_victim_and_quits_it_for_others() {
    let mut cfg = server_cfg();
    cfg.his = HisConfig::ircu("testnet");
    let mut h = H::ready(cfg);
    let o = h.oper(1, "op");
    let v = h.client(2, "victim");
    let w = h.client(3, "witness");
    h.ask(v, "JOIN #c");
    h.ask(w, "JOIN #c");
    h.take(o);
    h.take(w);
    h.take(v);
    h.send(o, "KILL victim :spamming");
    let lines = h.take(v);
    assert_eq!(
        lines,
        vec![
            ":*.testnet KILL victim :*.testnet (spamming)".to_string(),
            // `m_kill.c` 157: under HIS_KILLWHO the killer is `&me`, named as itself: `s_misc.c` 433-435 renders
            // `cli_name(IsServer(killer) ? &his : killer)`, and `&me` is `STAT_ME`, not `IsServer` (`client.h` 566).
            format!("ERROR :Closing Link: victim by {S} (Killed (*.testnet (spamming)))"),
        ]
    );
    assert!(h.server.client(v).is_none(), "closed");
    assert!(
        has(
            &h.take(w),
            ":victim!victim@192.0.2.2 QUIT :Killed (*.testnet (spamming))"
        ),
        "witness sees the quit"
    );
    let n = notices(&h.take(o));
    assert!(
        n.contains(
            &"Received KILL message for victim[victim@192.0.2.2] from op Path: 192.0.2.1!op (spamming)"
                .to_string()
        ),
        "{n:?}"
    );
    assert!(h.server.find_user("victim").is_none());
}

#[test]
fn without_his_killwho_the_killer_is_named() {
    let mut cfg = server_cfg();
    cfg.his.killwho = false;
    let mut h = H::ready(cfg);
    let o = h.oper(1, "op");
    let v = h.client(2, "victim");
    h.take(o);
    h.send(o, "KILL victim :bye");
    assert_eq!(
        h.take(v),
        vec![
            ":op!op@192.0.2.1 KILL victim :op (bye)".to_string(),
            "ERROR :Closing Link: victim by op (Killed (op (bye)))".to_string(),
        ]
    );
}

/// A hidden killer (`+x` with an account) is shown with its hidden host, as IRCu's `cli_user(sptr)->host`: in the
/// victim's `KILL` prefix (`sendcmdto_one(sptr, …)`) and in the notice's path (`m_kill.c` 289, `do_kill` 121-124).
#[test]
fn a_hidden_killer_shows_its_hidden_host() {
    let mut cfg = server_cfg();
    cfg.his.killwho = false;
    let mut h = H::ready(cfg);
    let o = h.oper(1, "op");
    h.hide_host(o, "Op");
    let v = h.client(2, "victim");
    h.take(o);
    h.send(o, "KILL victim :bye");
    let lines = h.take(v);
    assert_eq!(
        lines.first().map(String::as_str),
        Some(":op!op@Op.users.undernet.org KILL victim :op (bye)"),
        "{lines:?}"
    );
    let n = notices(&h.take(o));
    assert!(
        n.contains(
            &"Received KILL message for victim[victim@192.0.2.2] from op Path: Op.users.undernet.org!op (bye)"
                .to_string()
        ),
        "{n:?}"
    );
}

#[test]
fn local_operators_need_local_kill_and_channel_services_are_spared() {
    let mut h = H::ready(server_cfg());
    let l = h.client(1, "loc");
    assert!(has(&h.ask(l, "OPER local secret"), " 381 "));
    let v = h.client(2, "victim");
    h.take(l);
    let k = h.client(3, "service");
    // `+k` (set by the user's own server: here a host inject, until lets clients set it).
    let session = h.server.session_of(k).expect("session");
    h.input(ServerInput::Node(Input::Inject {
        request: RequestId(1),
        op: InjectOp::UserMode {
            session,
            changes: vec![UserModeChange::ChServ { on: true }],
        },
    }));
    assert_eq!(
        h.ask(l, "KILL service :bye"),
        vec![format!(
            ":{S} 484 loc KILL service :Cannot kill, kick or deop a network service"
        )]
    );
    h.send(l, "KILL victim :bye");
    assert!(has(&h.take(v), "ERROR :Closing Link: victim"));
}

/// `m_kill.c` 262-266: the privilege is checked before the victim is found to be a server, so an operator without
/// `KILL` gets `481`, not `483`, for a server's name.
#[test]
fn privilege_is_checked_before_a_server_target() {
    let mut h = H::ready(server_cfg());
    let hp = h.client(1, "help");
    assert!(has(&h.ask(hp, "OPER helper secret"), " 381 "));
    assert_eq!(
        h.ask(hp, &format!("KILL {S} :x")),
        vec![format!(
            ":{S} 481 help :Permission Denied: Insufficient privileges"
        )]
    );
}
