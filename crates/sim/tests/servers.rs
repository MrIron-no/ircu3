//! MAP and LINKS over the simulated mesh: one node down, a leaf-to-leaf link; and IRCu's head-in-sand hiding the
//! servers from MAP, LINKS, WHO and WHOIS across nodes.

use ircu3_core::ids::ServerId;
use ircu3_irc::server::ConnId;
use ircu3_node::config::{NodeConfig, Role};
use ircu3_sim::{SimNodeSpec, World, WorldOptions, network_config};

/// Hubs h1-h3 fully meshed, leaf l1 on h1, leaf l2 on h2, and a leaf link l1-l2.
fn world(seed: u64) -> World {
    world_with(seed, WorldOptions::default())
}

fn world_with(seed: u64, options: WorldOptions) -> World {
    let names = ["h1", "h2", "h3", "l1", "l2"];
    let members: Vec<(String, ServerId)> = names
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let links: Vec<(String, String)> = [
        ("h1", "h2"),
        ("h1", "h3"),
        ("h2", "h3"),
        ("h1", "l1"),
        ("h2", "l2"),
        ("l1", "l2"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    let mut network = network_config(&members, &links);
    for m in &mut network.members {
        if m.name.starts_with('l') {
            m.role = Role::Leaf;
        }
    }
    let specs = members
        .iter()
        .map(|(name, id)| SimNodeSpec {
            name: name.clone(),
            config: NodeConfig::with_defaults(name, *id, network.clone()),
        })
        .collect();
    let mut w = World::with_options(seed, specs, links, options);
    w.run_for_ms(2_000);
    w
}

/// Open and register `nick` on `node`.
fn client(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = w.client_open(node);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n").as_bytes(),
    );
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
    conn
}

fn ask(w: &mut World, conn: ConnId, command: &str) -> Vec<String> {
    w.client_take_lines(conn);
    w.client_send(conn, format!("{command}\r\n").as_bytes());
    w.run_for_ms(10);
    w.client_take_lines(conn)
}

#[test]
fn map_and_links_with_one_hub_down() {
    let mut w = world(1);
    let a = client(&mut w, "h1", "alice");
    client(&mut w, "h2", "bob");
    client(&mut w, "l2", "carol");
    w.kill("h3");
    w.run_for_ms(5_000);
    let map = ask(&mut w, a, "MAP");
    let s = ":h1.simnet";
    assert_eq!(
        map,
        vec![
            format!("{s} 015 alice :                    h1 h2 h3"),
            format!("{s} 015 alice :h1*  1u             -  o  x"),
            format!("{s} 015 alice :h2   1u             o  -  x"),
            format!("{s} 015 alice :h3    -  (offline)  x  x  -"),
            format!("{s} 015 alice :l1   0u             o  .  ."),
            format!("{s} 015 alice :l2   1u             .  o  ."),
            format!("{s} 015 alice :l1 <-> l2 o"),
            format!("{s} 017 alice :End of /MAP"),
        ],
        "\n{}",
        map.join("\n")
    );
    let links = ask(&mut w, a, "LINKS");
    assert_eq!(
        links,
        vec![
            format!("{s} 364 alice h1.simnet h1.simnet :0 ircu3 mesh server"),
            format!("{s} 364 alice h2.simnet h1.simnet :1 ircu3 mesh server"),
            format!("{s} 364 alice l1.simnet h1.simnet :1 ircu3 mesh server"),
            format!("{s} 364 alice l2.simnet h2.simnet :2 ircu3 mesh server"),
            format!("{s} 365 alice * :End of /LINKS list."),
        ],
        "\n{}",
        links.join("\n")
    );
}

#[test]
fn head_in_sand_hides_the_servers_across_nodes() {
    let mut w = world_with(
        1,
        WorldOptions {
            his: true,
            ..WorldOptions::default()
        },
    );
    let a = client(&mut w, "h1", "alice");
    let b = client(&mut w, "l2", "bob");
    w.client_send(a, b"JOIN #c\r\n");
    w.run_for_ms(200);
    w.client_send(b, b"JOIN #c\r\n");
    w.run_for_ms(500);
    w.client_take_lines(a);
    let s = ":h1.simnet";
    assert_eq!(
        ask(&mut w, a, "MAP"),
        vec![format!(
            "{s} NOTICE alice :/MAP has been disabled, from CFV-165."
        )]
    );
    assert_eq!(
        ask(&mut w, a, "LINKS"),
        vec![
            format!("{s} 365 alice * :End of /LINKS list."),
            format!("{s} NOTICE alice :/LINKS has been disabled, from CFV-165."),
        ]
    );
    let whois = ask(&mut w, a, "WHOIS bob");
    assert!(
        whois.contains(&format!(
            "{s} 312 alice bob *.simnet :The simnet Underworld"
        )),
        "{whois:?}"
    );
    let who = ask(&mut w, a, "WHO #c");
    assert!(
        who.iter().any(|l| l.contains(" *.simnet bob H :3 bob")),
        "{who:?}"
    );
    assert!(
        who.iter()
            .any(|l| l.contains(" *.simnet alice H@ :0 alice")),
        "{who:?}"
    );
    // Without head-in-sand (the sim default) the same queries name l2.
    let mut w = world(1);
    let a = client(&mut w, "h1", "alice");
    client(&mut w, "l2", "bob");
    let whois = ask(&mut w, a, "WHOIS bob");
    assert!(
        whois
            .iter()
            .any(|l| l.contains(" 312 alice bob l2.simnet ")),
        "{whois:?}"
    );
}
