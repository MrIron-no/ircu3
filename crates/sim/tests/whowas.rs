//! WHOWAS over the simulated mesh: each server records the nick changes and quits of every server's users it saw,
//! and a split quit (a server that stops being visible) as well.

use ircu3_core::ids::ServerId;
use ircu3_irc::server::ConnId;
use ircu3_sim::{World, node_specs};

/// Hubs h1-h3, fully meshed.
fn world(seed: u64) -> World {
    let members: Vec<(String, ServerId)> = ["h1", "h2", "h3"]
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let links: Vec<(String, String)> = [("h1", "h2"), ("h1", "h3"), ("h2", "h3")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let mut w = World::new(seed, node_specs(&members, &links), links);
    w.run_for_ms(2_000);
    w
}

fn client(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = w.client_open(node);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\n").as_bytes(),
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

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

#[test]
fn whowas_sees_remote_nick_changes_quits_and_split_quits() {
    let mut w = world(1);
    let a = client(&mut w, "h1", "alice");
    let b = client(&mut w, "h2", "bob");
    client(&mut w, "h3", "carol");
    w.client_send(b, b"NICK robert\r\n");
    w.run_for_ms(500);
    let lines = ask(&mut w, a, "WHOWAS bob");
    assert!(
        has(&lines, " 314 alice bob bob "),
        "nick change on h2 seen on h1: {lines:?}"
    );
    assert!(has(&lines, " 312 alice bob h2.simnet :"), "{lines:?}");
    w.client_send(b, b"QUIT :bye\r\n");
    w.run_for_ms(500);
    assert!(has(&ask(&mut w, a, "WHOWAS robert"), " 314 alice robert "));
    // h3 goes away: carol's split quit is recorded too.
    assert!(has(&ask(&mut w, a, "WHOWAS carol"), " 406 alice carol :"));
    w.kill("h3");
    w.run_for_ms(5_000);
    let lines = ask(&mut w, a, "WHOWAS carol");
    assert!(has(&lines, " 314 alice carol carol "), "{lines:?}");
    assert!(has(&lines, " 312 alice carol h3.simnet :"), "{lines:?}");
    // Each server keeps its own history: h2 saw the same.
    let c = client(&mut w, "h2", "dave");
    assert!(has(&ask(&mut w, c, "WHOWAS carol"), " 314 dave carol "));
}
