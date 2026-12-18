//! A completed hot reload is a server notice on every server (`SNO_NETWORK`): the reloaded server's
//! `ServerReloaded` event replicates, and each server notices its own operators when it applies it.

use ircu3_core::ids::ServerId;
use ircu3_irc::oper::OperBlock;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, network_config};

const NODES: [&str; 3] = ["h1", "h2", "h3"];

fn world(seed: u64) -> World {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let links: Vec<(String, String)> = [("h1", "h2"), ("h1", "h3"), ("h2", "h3")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let net = network_config(&members, &links);
    let specs = members
        .iter()
        .map(|(name, id)| SimNodeSpec {
            name: name.clone(),
            config: NodeConfig::with_defaults(name, *id, net.clone()),
        })
        .collect();
    let options = WorldOptions {
        opers: vec![OperBlock {
            name: "admin".into(),
            password_hash: "secret".into(),
            hosts: vec!["*@*".into()],
            class: "oper".into(),
            scope: None,
            cert_sha256: Vec::new(),
        }],
        ..WorldOptions::default()
    };
    let mut w = World::with_options(seed, specs, links, options);
    w.run_for_ms(BOOT_MS + 4_000);
    w
}

fn client(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = w.client_open_with(node, None, false);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\n").as_bytes(),
    );
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
    conn
}

#[test]
fn a_hot_reload_is_noticed_on_every_server() {
    let mut w = world(1);
    let watcher = client(&mut w, "h3", "watcher");
    w.client_send(watcher, b"OPER admin secret\r\n");
    w.run_for_ms(500);
    let lines = w.client_take_lines(watcher);
    assert!(lines.iter().any(|l| l.contains(" 381 ")), "{lines:?}");
    let name = w.server("h3").expect("alive").server_name_of(ServerId(1));
    w.hot_reloaded("h1", "ircd test", 5).expect("h1");
    w.run_for_ms(1_000);
    let lines = w.client_take_lines(watcher);
    let notice = format!("*** Notice -- {name} hot reloaded (ircd test, frozen 5 ms)");
    assert!(lines.iter().any(|l| l.contains(&notice)), "{lines:?}");
}
