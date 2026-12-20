//! The network config `STATS` queries and `v`/`V`: each query's exact lines, operators only, before and after a
//! signed config, and the remote form across a mesh.

use ircu3_core::encoding::hex32;
use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{self, NetConfig, NetRole};
use ircu3_core::oper::{OperClass, OperScope};
use ircu3_core::p10::{P10Config, ServerNumeric};
use ircu3_core::privs::Priv;
use ircu3_core::service::{Scope, Scopes, ServiceGrant};
use ircu3_node::frame::ProtocolRange;

use crate::commands::query::SERVER_INFO;
use crate::commands::tests::oper::*;
use crate::server::config_notice::head12;
use crate::server::test_mesh::{self, Mesh};

/// A signing time in Unix milliseconds, as `ircd network sign` versions a config.
const VERSION: u64 = 1_797_776_817_549;

fn e219(q: &str) -> String {
    format!(":{S} 219 op {q} :End of /STATS report")
}

fn d(text: &str) -> String {
    format!(":{S} 249 op :{text}")
}

fn chain_head(h: &H) -> String {
    head12(&netconfig::chain_head_id(&h.server.state().network_chain).expect("a config"))
}

/// hub1, the gateway `gw` and the service member `svc` (no mesh addresses); a P10 border, a service grant, an
/// extra operator class and settings, limits and quorum off their defaults.
fn full_config(h: &H) -> NetConfig {
    let mut c = h
        .server
        .node()
        .network()
        .to_net_config(VERSION, netconfig::public_key(&ADMIN));
    let mut gw = c.members[0].clone();
    gw.id = ServerId(2);
    gw.name = "gw".into();
    gw.role = NetRole::Gateway;
    gw.votes = 0;
    gw.address = None;
    let mut svc = gw.clone();
    svc.id = ServerId(3);
    svc.name = "svc".into();
    svc.role = NetRole::Service;
    c.members.push(gw);
    c.members.push(svc);
    for b in ["gw", "svc"] {
        c.links.push(netconfig::NetLink {
            a: "hub1".into(),
            b: b.into(),
        });
    }
    c.p10 = Some(Box::new(P10Config {
        name: "mesh.testnet".into(),
        numeric: ServerNumeric(1),
        description: "the mesh".into(),
        gateway: "gw".into(),
        oper_class: "oper".into(),
        uworld: vec!["uworld.testnet".into()],
        servers: Vec::new(),
        uplinks: vec!["p10hub.testnet".into()],
        network_features: true,
        network_time: false,
    }));
    c.services = vec![ServiceGrant {
        member: "svc".into(),
        scopes: Scopes::of(&[Scope::UserOpmode, Scope::Pseudo]),
        nicks: vec!["X*".into(), "Y".into()],
        max_pseudo_users: 5,
        umodes: "dik".into(),
        gline_max_ms: 0,
        oper_classes: vec!["oper".into()],
    }];
    c.oper_classes.push(OperClass {
        name: "zlocal".into(),
        privs: [Priv::Kill].into_iter().collect(),
        scope: OperScope::Servers(vec![ServerId(1), ServerId(3)]),
    });
    c.settings.hidden_host = "users.example.net".into();
    c.limits.nicklen = 15;
    c.quorum.suspend_ms = 7_200_000;
    c.check().expect("a valid config");
    c
}

#[test]
fn users_get_481_for_every_network_config_query() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    for q in [
        "N",
        "netconfig",
        "M",
        "members",
        "operclasses",
        "settings",
        "settings all",
        "limits",
        "p10",
        "services",
        "quorum",
        "netchain",
        "v",
        "V",
        &format!("N {S}"),
    ] {
        assert_eq!(
            h.ask(u, &format!("STATS {q}")),
            vec![format!(
                ":{S} 481 user :Permission Denied: Insufficient privileges"
            )],
            "{q}"
        );
    }
    // `n` and `m` are not `N` and `M`: `m` is IRCu's commands (hidden too), `n` the help.
    assert!(
        h.ask(u, "STATS n")
            .last()
            .is_some_and(|l| l.ends_with(" * :End of /STATS report"))
    );
}

#[test]
fn before_any_signed_config_the_start_up_network_and_defaults() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    assert_eq!(
        h.ask(o, "STATS N"),
        vec![d("N testnet * * * * 1 0 3 0 none"), e219("N")]
    );
    assert_eq!(
        h.ask(o, "STATS M"),
        vec![d("M 1 hub1 hub 1 hub1:7000 * yes here"), e219("M")]
    );
    assert_eq!(h.ask(o, "STATS netchain"), vec![e219("netchain")]);
    assert_eq!(h.ask(o, "STATS services"), vec![e219("services")]);
    assert_eq!(h.ask(o, "STATS p10"), vec![d("p10 * * * * *"), e219("p10")]);
    assert_eq!(
        h.ask(o, "STATS quorum"),
        vec![d("quorum 3600000 1 1 1"), e219("quorum")]
    );
    assert_eq!(
        h.ask(o, "STATS limits"),
        vec![d("limit nicklen 12 12"), e219("limits")]
    );
    assert_eq!(h.ask(o, "STATS settings"), vec![e219("settings")]);
}

#[test]
fn each_query_has_its_fixed_columns() {
    let mut cfg = server_cfg();
    cfg.his.trace = false;
    let mut h = H::ready(cfg);
    let o = h.oper(1, "op");
    let config = full_config(&h);
    h.propose(config.clone());
    let head = chain_head(&h);
    let fp = &hex32(&netconfig::public_key(&ADMIN))[..12];
    assert_eq!(
        h.ask(o, "STATS N"),
        vec![
            d(&format!(
                "N testnet {VERSION} {head} 1797776817 {fp} 3 2 4 1 none"
            )),
            e219("N")
        ]
    );
    assert_eq!(
        h.ask(o, "STATS netconfig")[0],
        d(&format!(
            "N testnet {VERSION} {head} 1797776817 {fp} 3 2 4 1 none"
        ))
    );
    assert_eq!(
        h.ask(o, "STATS M"),
        vec![
            d("M 1 hub1 hub 1 hub1:7000 * yes here"),
            d("M 2 gw gateway 0 * * no here"),
            d("M 3 svc service 0 * * no here"),
            e219("M"),
        ]
    );
    let classes = h.ask(o, "STATS operclasses");
    assert_eq!(classes.len(), 5, "{classes:?}");
    assert_eq!(
        classes[1],
        d("operclass helper network chan_limit,show_invis,show_all_invis,whox,display")
    );
    assert_eq!(classes[3], d("operclass zlocal hub1,svc kill"));
    assert!(classes[0].starts_with(&d("operclass admin network chan_limit,")));
    assert_eq!(classes[4], e219("operclasses"));
    assert_eq!(
        h.ask(o, "STATS settings"),
        vec![
            d("setting settings.hidden_host users.example.net"),
            d("setting his.trace false"),
            e219("settings")
        ]
    );
    let all = h.ask(o, "STATS settings all");
    for row in [
        "setting settings.host_hiding true",
        "setting settings.hidden_host users.example.net",
        "setting settings.hidden_ip 127.0.0.1",
        "setting his.trace false",
        "setting his.map true",
        "setting his.stats.u false",
        "setting his.stats.k true",
        "setting his.stats.iauth true",
        "setting his.servername *.testnet",
        "setting his.serverinfo The testnet Underworld",
        "setting his.urlservers *",
    ] {
        assert!(all.contains(&d(row)), "{row}: {all:?}");
    }
    assert_eq!(all.last(), Some(&e219("settings")));
    // The IRCu form names the server first.
    assert_eq!(h.ask(o, &format!("STATS settings {S} all")), all);
    assert_eq!(
        h.ask(o, "STATS limits"),
        vec![d("limit nicklen 15 12"), e219("limits")]
    );
    assert_eq!(
        h.ask(o, "STATS p10"),
        vec![
            d("p10 gw mesh.testnet uworld.testnet p10hub.testnet on"),
            e219("p10")
        ]
    );
    assert_eq!(
        h.ask(o, "STATS services"),
        vec![
            d("service svc no 5 dik oper X*,Y pseudo,user.opmode"),
            e219("services")
        ]
    );
    assert_eq!(
        h.ask(o, "STATS quorum"),
        vec![d("quorum 7200000 1 1 1"), e219("quorum")]
    );
    assert_eq!(
        h.ask(o, "STATS netchain"),
        vec![
            d(&format!("netchain {VERSION} {head} * 1797776817")),
            e219("netchain")
        ]
    );
    // A second config, versioned by hand: newest first, naming its parent; no signing time in its version.
    let mut next = config;
    next.version = VERSION + 1;
    h.propose(next);
    let head2 = chain_head(&h);
    assert_eq!(
        h.ask(o, "STATS netchain"),
        vec![
            d(&format!(
                "netchain {} {head2} {head} 1797776817",
                VERSION + 1
            )),
            d(&format!("netchain {VERSION} {head} * 1797776817")),
            e219("netchain")
        ]
    );
    // A version set by hand is no signing time.
    assert_eq!(super::signed_unix(5), "*");
}

/// The on-disk column: the running config against the server's `network.toml`, version and admin key aside.
#[test]
fn on_disk_compares_the_network_file() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    let config = full_config(&h);
    h.propose(config.clone());
    let mut file = config.clone();
    file.version = 0;
    file.admin_key = [0; 32];
    h.server.set_network_file(Some(file.clone()));
    assert!(h.ask(o, "STATS N")[0].ends_with(" same"));
    file.limits.nicklen = 12;
    h.server.set_network_file(Some(file));
    assert!(h.ask(o, "STATS N")[0].ends_with(" differs"));
}

/// `v` and `V` (ircu2 `stats_servers_verbose`) on a lone hub whose network has a P10 border: its P10 numeric is the
/// border's plus its id (`AC`), then its mesh id.
#[test]
fn v_and_cap_v_follow_ircu2_formats() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    h.propose(full_config(&h));
    let started = h.server.started_unix();
    let p = ProtocolRange::BUILD.max.0;
    assert!(p < 10, "one digit, as the expected lines are written");
    // `:%-20s %-20s Flags  Hops %-8s %5s %4s %4s %4s %5s %6s %-6s %-10s Info`
    let header = "Servername           Uplink               Flags  Hops Numeric    Lag  RTT   Up Down Users    Max \
                  Proto  LinkTS     Info";
    // `:%-20s %-20s %c%c%c%c%c%c %4i %-8s %5i %4i %4i %4i %5i %6i P%-2i    %10Tu %s`
    let row = format!(
        "hub1.testnet         hub1.testnet         --H---    0 AC(1)        0    0    0    0     1 262143 P{p}     \
         {started:>10} {SERVER_INFO}"
    );
    assert_eq!(
        h.ask(o, "STATS v"),
        vec![
            format!(":{S} 236 op :{header}"),
            format!(":{S} 236 op :{row}"),
            e219("v")
        ]
    );
    // `%s %s %c%c%c%c%c%c %i %s %u %i %i %i %i %i %i P%i %Tu :%s`
    assert_eq!(
        h.ask(o, "STATS V"),
        vec![
            format!(
                ":{S} 236 op hub1.testnet hub1.testnet --H--- 0 AC 1 0 0 0 0 1 262143 P{p} {started} :{SERVER_INFO}"
            ),
            e219("V")
        ]
    );
    // A mask: only the servers whose name matches.
    assert_eq!(h.ask(o, &format!("STATS V {S} nowhere.*")), vec![e219("V")]);
}

/// A registered operator on `hub` (index).
fn mesh_oper(m: &mut Mesh, hub: usize, nick: &str) -> crate::server::ConnId {
    let conn = m.plain(hub, &format!("192.0.2.{}", 30 + hub), nick);
    m.send(conn, "OPER global secret\r\n");
    let lines = m.take(conn);
    assert!(test_mesh::has(&lines, " 381 "), "{lines:?}");
    conn
}

/// `STATS <query> <server>`: the other server answers with its own view; `v` shows the mesh with uplinks, hops,
/// the TLS flag and the link's protocol.
#[test]
fn remote_form_and_the_mesh_in_v() {
    let mut m = Mesh::new(3);
    let op = mesh_oper(&mut m, 0, "op");
    m.send(op, "STATS N hub2.testnet\r\n");
    m.run(500);
    let lines = m.take(op);
    let head =
        head12(&netconfig::chain_head_id(&m.server(1).state().network_chain).expect("config"));
    let fp = &hex32(&netconfig::public_key(&test_mesh::ADMIN))[..12];
    assert_eq!(
        lines,
        vec![
            format!(":hub2.testnet 249 op :N testnet 1 {head} * {fp} 3 3 3 0 none"),
            ":hub2.testnet 219 op N :End of /STATS report".to_string(),
        ]
    );
    m.send(op, "STATS M hub3.testnet\r\n");
    m.run(500);
    let lines = m.take(op);
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert_eq!(
        lines[1],
        format!(
            ":hub3.testnet 249 op :M 2 hub2 hub 1 hub2:7000 {} yes here",
            test_mesh::client_addr(2)
        )
    );
    m.send(op, "STATS V\r\n");
    let lines = m.take(op);
    assert_eq!(lines.len(), 4, "{lines:?}");
    let p = ProtocolRange::BUILD.max.0;
    for (line, name) in lines.iter().skip(1).zip(["hub2.testnet", "hub3.testnet"]) {
        let prefix = format!(":hub1.testnet 236 op {name} hub1.testnet --H--Z 1 * ");
        assert!(line.starts_with(&prefix), "{line}");
        assert!(line.contains(&format!(" 262143 P{p} ")), "{line}");
        assert!(line.ends_with(&format!(" :{SERVER_INFO}")), "{line}");
    }
    m.send(op, "STATS v hub3.testnet\r\n");
    m.run(500);
    let lines = m.take(op);
    assert_eq!(lines.len(), 5, "{lines:?}");
    assert!(
        lines[1].starts_with(
            ":hub3.testnet 236 op :hub3.testnet         hub3.testnet         --H---    0 *(3)"
        ),
        "{lines:?}"
    );
}
