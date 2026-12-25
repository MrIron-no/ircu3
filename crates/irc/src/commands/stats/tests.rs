//! STATS (`m_stats.c`, `s_stats.c`) on one server: the operator and `HIS_STATS_*` checks, the ported queries and
//! `219`. Remote STATS over the query frames: `crates/sim/tests/opers.rs`.

use crate::commands::tests::oper::*;

fn e219(nick: &str, q: &str) -> String {
    format!(":{S} 219 {nick} {q} :End of /STATS report")
}

/// `STATS b` (ircu3's registration checks; ircu2's `iauth` by name too): operators only;
/// a header, then one line per check of the signed config (none here).
#[test]
fn checks_are_operator_only() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    assert_eq!(
        h.ask(u, "STATS b"),
        vec![format!(
            ":{S} 481 user :Permission Denied: Insufficient privileges"
        )]
    );
    let o = h.oper(2, "op");
    let header = format!(
        ":{S} 249 op :check server kind sent ok no more again timeout unreachable disabled"
    );
    assert_eq!(h.ask(o, "STATS b"), vec![header.clone(), e219("op", "b")]);
    assert_eq!(
        h.ask(o, "STATS checks"),
        vec![header.clone(), e219("op", "checks")]
    );
    assert_eq!(h.ask(o, "STATS iauth"), vec![header, e219("op", "iauth")]);
    // `B` is not `b` (case-sensitive): the help.
    assert_eq!(h.ask(o, "STATS B").last(), Some(&e219("op", "*")));
}

#[test]
fn users_get_481_for_hidden_queries_and_uptime_for_u() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    for q in ["o", "O", "k", "c", "mesh", "operators", "f", "q"] {
        assert_eq!(
            h.ask(u, &format!("STATS {q}")),
            vec![format!(
                ":{S} 481 user :Permission Denied: Insufficient privileges"
            )],
            "{q}"
        );
    }
    let lines = h.ask(u, "STATS u");
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[0].starts_with(&format!(":{S} 242 user :Server Up 0 days, 0:00:")));
    assert_eq!(
        lines[1],
        format!(":{S} 250 user :Highest connection count: 1 (1 clients)")
    );
    assert_eq!(lines[2], e219("user", "u"));
    // `w` is not hidden either (`HIS_STATS_w` is off by default): the userload, as notices.
    let lines = h.ask(u, "STATS w");
    assert_eq!(lines.len(), 5, "{lines:?}");
    assert_eq!(
        lines[0],
        format!(":{S} NOTICE user :Minute  Hour    Day   Yest. YYest. Userload for:")
    );
    assert!(lines[1].ends_with("   local clients"), "{lines:?}");
    assert!(lines[3].ends_with("   total connections"), "{lines:?}");
    assert_eq!(lines[4], e219("user", "w"));
    // `U` is case-sensitive (uworld); `uptime` by name.
    assert!(has(&h.ask(u, "STATS uptime"), " 242 user "));
}

/// `STATS w` (`calc_load`): one client for the whole of the last minute reads `1.0` for it.
#[test]
fn userload_averages_this_servers_clients() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    // Three minutes in steps the client answers, so it is not timed out.
    for _ in 0..6 {
        h.advance(h.now_ms + 30_000);
        h.ask(u, "PONG :x");
    }
    let lines = h.ask(u, "STATS w");
    assert!(
        lines[1].contains(":   1.0  ") && lines[1].ends_with("   local clients"),
        "{lines:?}"
    );
    assert!(lines[2].ends_with("   total clients"), "{lines:?}");
}

/// `STATS y` (`report_classes`): the built-in default class and each `[[class]]`, with its clients now.
#[test]
fn classes_are_listed_with_their_clients() {
    let mut cfg = server_cfg();
    cfg.classes.push(crate::config::ConnClass {
        name: "bots".into(),
        sendq: 4_000_000,
        maxflood: 8192,
        pingfreq_secs: 300,
        maxlinks: 50,
    });
    let mut h = H::ready(cfg);
    let o = h.oper(1, "op");
    assert_eq!(
        h.ask(o, "STATS y"),
        vec![
            format!(":{S} 218 op Y default 90 0 0 524288 1024 1 +"),
            format!(":{S} 218 op Y bots 300 0 50 4000000 8192 0 +"),
            e219("op", "y"),
        ]
    );
    let u = h.client(2, "user");
    assert_eq!(
        h.ask(u, "STATS y"),
        vec![format!(
            ":{S} 481 user :Permission Denied: Insufficient privileges"
        )],
        "HIS_STATS_y"
    );
}

/// `STATS m` (`stats_commands`): the commands registered clients sent, with their counts and bytes; `STATS t`
/// (`tstats`): the totals, the unknown commands among them.
#[test]
fn commands_and_totals_are_counted() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    h.ask(o, "AWAY :gone");
    h.ask(o, "AWAY");
    h.ask(o, "BOGUS");
    let lines = h.ask(o, "STATS m");
    // `AWAY gone` and `AWAY`, each with its CR LF.
    assert!(has(&lines, &format!(":{S} 212 op AWAY 2 17")), "{lines:?}");
    assert!(has(&lines, &format!(":{S} 212 op OPER 1 ")), "{lines:?}");
    assert!(!has(&lines, " BOGUS "), "{lines:?}");
    let lines = h.ask(o, "STATS t");
    assert!(
        has(&lines, &format!(":{S} 249 op :accepts 1 refused 0")),
        "{lines:?}"
    );
    assert!(has(&lines, ":unknown commands 1"), "{lines:?}");
    assert!(has(&lines, ":connected 1 0"), "{lines:?}");
    let sent = lines
        .iter()
        .find_map(|l| l.split(":bytes sent ").nth(1))
        .and_then(|v| v.split(' ').next())
        .and_then(|v| v.parse::<u64>().ok())
        .expect("bytes sent");
    assert!(sent > 100, "{lines:?}");
    assert_eq!(lines.last(), Some(&e219("op", "t")));
}

/// `STATS l` (`stats_links`): the header and the server links (none on this lone server); with a mask, the client
/// connections whose nick matches, a `+i` user hidden from a wildcard mask of another user.
#[test]
fn links_lists_server_links_and_matching_clients() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    let u = h.client(2, "user");
    h.ask(u, "MODE user +i");
    let header =
        format!(":{S} 211 op Connection SendQ SendM SendKBytes RcveM RcveKBytes :Open since");
    assert_eq!(h.ask(o, "STATS l"), vec![header.clone(), e219("op", "l")]);
    let lines = h.ask(o, &format!("STATS l {S} u*"));
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(
        lines[1].starts_with(&format!(":{S} 211 op user 0 ")),
        "{lines:?}"
    );
    h.server.set_his(crate::config::HisConfig::off("testnet"));
    let o2 = h.client(3, "other");
    assert_eq!(
        h.ask(o2, &format!("STATS l {S} u*")).len(),
        2,
        "+i hidden from a mask"
    );
    assert_eq!(
        h.ask(o2, &format!("STATS l {S} user")).len(),
        3,
        "the exact nick finds it"
    );
}

#[test]
fn unknown_queries_are_the_help() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    let lines = h.ask(u, "STATS nonsense");
    assert_eq!(lines.last(), Some(&e219("user", "*")));
    assert!(has(
        &lines,
        ":u (uptime) - Current uptime & highest connection count."
    ));
    assert!(has(&lines, ":  (mesh) - Mesh node state (ircu3)."));
    assert!(!has(&lines, "(help)"));
    // Sorted by name, as stats_init does.
    assert!(
        lines[0].ends_with(":i (access) - Connection authorization lines."),
        "{lines:?}"
    );
}

#[test]
fn operators_get_the_configured_blocks() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    let lines = h.ask(o, "STATS o");
    assert_eq!(
        lines,
        vec![
            format!(":{S} 243 op O *@* * admin oper"),
            format!(":{S} 243 op O *@* * local oper"),
            format!(":{S} 243 op O *@* * tls oper"),
            format!(":{S} 243 op O *@198.51.100.0/24 * lan oper"),
            format!(":{S} 243 op O *@* * away oper"),
            format!(":{S} 243 op O *@* * helper helper"),
            e219("op", "o"),
        ]
    );
    // No `Kill` blocks (bans are network-wide): `k`/`K` answer 219 alone, as IRCu's letters without an ircu3
    // counterpart; `HIS_STATS_k` still hides it from users.
    assert_eq!(h.ask(o, "STATS k"), vec![e219("op", "k")]);
    assert_eq!(h.ask(o, "STATS K"), vec![e219("op", "K")]);
    assert_eq!(h.ask(o, "STATS klines"), vec![e219("op", "klines")]);
    let mut cfg = server_cfg();
    cfg.his.stats.set('k', false);
    cfg.his.remote = false;
    let mut h = H::ready(cfg);
    let u = h.client(1, "user");
    assert_eq!(h.ask(u, "STATS k"), vec![e219("user", "k")]);
    assert_eq!(
        h.ask(u, &format!("STATS k {S} *.example")),
        vec![e219("user", "k")]
    );
}

#[test]
fn features_and_mesh() {
    let mut cfg = server_cfg();
    cfg.his.trace = false;
    let mut h = H::ready(cfg);
    let o = h.oper(1, "op");
    assert_eq!(
        h.ask(o, "STATS f"),
        vec![format!(":{S} 238 op F HIS_TRACE FALSE"), e219("op", "f")]
    );
    let all = h.ask(o, "STATS F");
    assert!(has(&all, " 238 op f HIS_WALLOPS TRUE"), "{all:?}");
    assert!(has(&all, " 238 op f HIS_STATS_u FALSE"), "{all:?}");
    assert!(has(&all, " 238 op f HIS_URLSERVERS"), "{all:?}");
    let mesh = h.ask(o, "STATS mesh");
    assert!(
        has(
            &mesh,
            &format!(":{S} 249 op :Node hub1 (id 1, incarnation 7): phase Ready, ready")
        ),
        "{mesh:?}"
    );
    assert!(
        has(
            &mesh,
            &format!(":{S} 249 op :Rules version 2 (this build up to 2)")
        ),
        "{mesh:?}"
    );
    assert!(
        has(&mesh, " :Majority yes, branch none, 1 of 1 servers visible"),
        "{mesh:?}"
    );
    assert_eq!(mesh.last(), Some(&e219("op", "mesh")));
}

#[test]
fn a_server_target_follows_his_remote() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    // HIS_REMOTE (on): a non-operator may not name a server.
    assert!(has(&h.ask(u, &format!("STATS u {S}")), " 481 user "));
    let o = h.oper(2, "op");
    assert!(has(&h.ask(o, &format!("STATS u {S}")), " 242 op "));
    assert_eq!(
        h.ask(o, "STATS u nowhere"),
        vec![format!(":{S} 402 op nowhere :No such server")]
    );
}
