//! An operator's PRIVMSG and NOTICE to `$<server mask>` and `$@<host mask>` across three simulated servers (ircu2
//! `mo_privmsg`/`mo_notice` → `relay_masked_message`): each server delivers to its matching clients, the mask as
//! the target; `413` and `414` for a mask without a top-level label or with a wildcard in it; anyone else's `$`
//! target is a nick (`401`).

use ircu3_core::ids::ServerId;
use ircu3_irc::oper::OperBlock;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, network_config};

/// h1, h2, h3 fully meshed, one global operator block `admin`/`secret`.
fn world(seed: u64) -> World {
    let names = ["h1", "h2", "h3"];
    let members: Vec<(String, ServerId)> = names
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let links: Vec<(String, String)> = [("h1", "h2"), ("h2", "h3"), ("h1", "h3")]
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

fn client(w: &mut World, node: &str, ip: &str, nick: &str, caps: &str) -> ConnId {
    let conn = w.client_open_from(node, Some(ip));
    let req = if caps.is_empty() {
        String::new()
    } else {
        format!("CAP REQ :{caps}\r\nCAP END\r\n")
    };
    w.client_send(
        conn,
        format!("{req}NICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\n").as_bytes(),
    );
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
    conn
}

fn ask(w: &mut World, conn: ConnId, text: &str) -> Vec<String> {
    w.client_take_lines(conn);
    w.client_send(conn, format!("{text}\r\n").as_bytes());
    w.run_for_ms(500);
    w.client_take_lines(conn)
}

#[test]
fn an_operators_masked_messages_reach_the_matching_clients() {
    let mut w = world(41);
    let op = client(&mut w, "h1", "192.0.2.1", "op", "echo-message");
    w.client_send(op, b"OPER admin secret\r\n");
    w.run_for_ms(500);
    assert!(w.client_take_lines(op).iter().any(|l| l.contains(" 381 ")));
    let a = client(&mut w, "h1", "192.0.2.2", "a", "");
    let b = client(&mut w, "h2", "198.51.100.3", "b", "");
    let c = client(&mut w, "h3", "198.51.100.4", "c", "");
    let all = |w: &mut World| [a, b, c].map(|x| w.client_take_lines(x));

    // `$<server mask>`: the clients of the matching servers; the sender has its echo once.
    let lines = ask(&mut w, op, "PRIVMSG $h3.simnet :to h3");
    let prefix = ":op!op@192.0.2.1";
    assert_eq!(lines, vec![format!("{prefix} PRIVMSG $h3.simnet :to h3")]);
    let [la, lb, lc] = all(&mut w);
    assert!(la.is_empty() && lb.is_empty(), "{la:?} {lb:?}");
    assert_eq!(lc, vec![format!("{prefix} PRIVMSG $h3.simnet :to h3")]);

    ask(&mut w, op, "NOTICE $*.simnet :everyone");
    for got in all(&mut w) {
        assert_eq!(got, vec![format!("{prefix} NOTICE $*.simnet :everyone")]);
    }

    // `$@<host mask>`: the clients whose host matches, on any server.
    ask(&mut w, op, "PRIVMSG $@198.51.*.4 :by host");
    let [la, lb, lc] = all(&mut w);
    assert!(la.is_empty() && lb.is_empty(), "{la:?} {lb:?}");
    assert_eq!(lc, vec![format!("{prefix} PRIVMSG $@198.51.*.4 :by host")]);

    // No top-level label, a wildcard in it.
    assert_eq!(
        ask(&mut w, op, "PRIVMSG $simnet :x"),
        vec![":h1.simnet 413 op $simnet :No toplevel domain specified".to_string()]
    );
    assert_eq!(
        ask(&mut w, op, "NOTICE $*.sim* :x"),
        vec![":h1.simnet 414 op $*.sim* :Wildcard in toplevel Domain".to_string()]
    );
    assert_eq!(
        ask(&mut w, op, "PRIVMSG $@198.51.100.* :x"),
        vec![":h1.simnet 414 op $@198.51.100.* :Wildcard in toplevel Domain".to_string()]
    );
    let [la, lb, lc] = all(&mut w);
    assert!(la.is_empty() && lb.is_empty() && lc.is_empty());

    // Not an operator: the target is a nick.
    assert_eq!(
        ask(&mut w, a, "PRIVMSG $*.simnet :x"),
        vec![":h1.simnet 401 a $*.simnet :No such nick".to_string()]
    );
    let [_, lb, lc] = all(&mut w);
    assert!(lb.is_empty() && lc.is_empty());
}
