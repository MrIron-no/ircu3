//! A message and its sender's `QUIT` in one burst: IRCu delivers a `PRIVMSG` sent before the `QUIT`, so every
//! other server's recipients get it, even where the message and the `QUIT` arrive in one read and are applied
//! together (docs/design/split-semantics.md "A message and a later event in one batch").
//!
//! Topology: hubs h1, h2 with leaves l1 (on h1) and l2 (on h2). alice on l1 sends `#c` a message, dave on l2 a
//! private one and a `NOTICE`, then quits, in one write. Every other server is paused while that happens and then
//! reads what was sent to it in one go (`World::resume_coalesced`), so the messages and the `QUIT` reach each of
//! them in one batch. `SIM_SEEDS` sets the seeds (default 20); `SIM_SEED_BASE` the first.

use ircu3_core::ids::ServerId;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, network_config, seed_range_capped};

const NODES: [(&str, u32); 4] = [("h1", 1), ("h2", 2), ("l1", 3), ("l2", 4)];
const TREE: [(&str, &str); 3] = [("h1", "h2"), ("h1", "l1"), ("h2", "l2")];

fn world(seed: u64) -> World {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .map(|(n, i)| (n.to_string(), ServerId(*i)))
        .collect();
    let links: Vec<(String, String)> = TREE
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
    let mut w = World::new(seed, specs, links);
    w.run_for_ms(BOOT_MS + 4_000);
    w
}

/// The lines `conn` received since the last call, `PING`s answered and left out.
fn lines(w: &mut World, conn: ConnId) -> Vec<String> {
    let mut out = Vec::new();
    for l in w.client_take_lines(conn) {
        if let Some(token) = l.strip_prefix("PING ") {
            w.client_send(conn, format!("PONG {token}\r\n").as_bytes());
        } else {
            out.push(l);
        }
    }
    out
}

/// `nick` registered on `node`, in `#c`.
fn client(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = w.client_open(node);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nJOIN #c\r\n").as_bytes(),
    );
    w.run_for_ms(500);
    let got = lines(w, conn);
    assert!(got.iter().any(|l| l.contains(" 001 ")), "{nick}: {got:?}");
    conn
}

fn position(lines: &[String], needle: &str) -> Option<usize> {
    lines.iter().position(|l| l.contains(needle))
}

#[test]
fn a_privmsg_then_quit_in_one_burst_reaches_every_other_server() {
    for seed in seed_range_capped(20) {
        let mut w = world(seed);
        let alice = client(&mut w, "l1", "alice");
        let receivers = [
            ("h1", client(&mut w, "h1", "bob")),
            ("h2", client(&mut w, "h2", "carol")),
            ("l2", client(&mut w, "l2", "dave")),
        ];
        w.run_for_ms(1_000);
        for (_, c) in receivers {
            lines(&mut w, c);
        }
        lines(&mut w, alice);
        let before: Vec<u64> = receivers
            .iter()
            .map(|(n, _)| w.server(n).expect("alive").counters().dropped_deliveries)
            .collect();

        for (node, _) in receivers {
            w.pause(node);
        }
        w.client_send(
            alice,
            b"PRIVMSG #c :to the channel\r\nPRIVMSG dave :to dave\r\nNOTICE dave :a notice\r\nQUIT :gone\r\n",
        );
        w.run_for_ms(200);
        // Along the tree, each server reads what its upstream sent in one go.
        for (node, _) in receivers {
            w.resume_coalesced(node);
            w.run_for_ms(200);
        }
        w.run_for_ms(1_000);

        for ((node, conn), dropped) in receivers.into_iter().zip(before) {
            let got = lines(&mut w, conn);
            let channel = position(&got, "alice!alice@");
            let quit = position(&got, " QUIT :Quit: gone");
            assert!(
                got.iter()
                    .any(|l| l.ends_with("PRIVMSG #c :to the channel") && l.starts_with(":alice!")),
                "seed {seed}, {node}: {got:?}"
            );
            assert!(
                channel.is_some() && quit.is_some(),
                "seed {seed}, {node}: {got:?}"
            );
            if node == "l2" {
                for text in ["PRIVMSG dave :to dave", "NOTICE dave :a notice"] {
                    assert!(
                        got.iter()
                            .any(|l| l.starts_with(":alice!") && l.ends_with(text)),
                        "seed {seed}, {node}: {text}: {got:?}"
                    );
                }
            }
            assert_eq!(
                w.server(node).expect("alive").counters().dropped_deliveries,
                dropped,
                "seed {seed}, {node}: nothing dropped"
            );
        }
    }
}
