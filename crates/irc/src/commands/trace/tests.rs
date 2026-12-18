//! TRACE (`m_trace.c` `do_trace`) on one server. Remote TRACE: `crates/sim/tests/opers.rs`.

use crate::commands::tests::oper::*;

#[test]
fn trace_is_481_under_his_trace_for_users() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    assert_eq!(
        h.ask(u, "TRACE"),
        vec![format!(
            ":{S} 481 user :Permission Denied: Insufficient privileges"
        )]
    );
}

#[test]
fn an_operator_traces_this_server() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    let u = h.client(2, "user");
    h.ask(u, "MODE user +i");
    h.open(3, "192.0.2.3", None);
    let lines = h.ask(o, "TRACE");
    assert_eq!(
        lines,
        vec![
            format!(":{S} 204 op Oper default op[op@192.0.2.1] 0"),
            format!(":{S} 205 op User default user[user@192.0.2.2] 0"),
            format!(":{S} 203 op ???? default *"),
            format!(":{S} 209 op Class default 2"),
            format!(":{S} 262 op :End of TRACE"),
        ]
    );
    assert_eq!(
        h.ask(o, "TRACE user"),
        vec![
            format!(":{S} 205 op User default user[user@192.0.2.2] 0"),
            format!(":{S} 262 op :End of TRACE"),
        ]
    );
    assert_eq!(
        h.ask(o, "TRACE x nowhere"),
        vec![format!(":{S} 402 op nowhere :No such server")]
    );
}

#[test]
fn without_his_trace_users_see_operators_and_named_users() {
    let mut cfg = server_cfg();
    cfg.his.trace = false;
    let mut h = H::ready(cfg);
    let u = h.client(1, "user");
    h.oper(2, "op");
    let v = h.client(3, "vis");
    h.ask(v, "MODE vis +i");
    let lines = h.ask(u, "TRACE");
    // A user listing the whole server sees operators only (`!dow || IsAnOper(acptr)`).
    assert_eq!(
        lines,
        vec![
            format!(":{S} 204 user Oper default op[op@192.0.2.2] 0"),
            format!(":{S} 262 user :End of TRACE"),
        ]
    );
    assert!(has(
        &h.ask(u, "TRACE vis"),
        " 205 user User default vis[vis@192.0.2.3] "
    ));
}
