//! Operator commands across the simulated mesh: replicated operator status (WHOIS `313`
//! on other servers), KILL of another server's user (every node converges, the victim's server sends it `ERROR` and
//! closes it), network-wide WALLOPS, remote STATS and TRACE over the query frames, SQUIT and CONNECT.

use ircu3_core::ids::ServerId;
use ircu3_irc::oper::OperBlock;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, network_config};

fn options() -> WorldOptions {
    WorldOptions {
        opers: vec![
            OperBlock {
                name: "admin".into(),
                password_hash: "secret".into(),
                hosts: vec!["*@*".into()],
                class: "oper".into(),
                scope: None,
                cert_sha256: Vec::new(),
            },
            OperBlock {
                name: "loc".into(),
                password_hash: "secret".into(),
                hosts: vec!["*@*".into()],
                class: "oper".into(),
                scope: Some(vec!["h1".into()]),
                cert_sha256: Vec::new(),
            },
        ],
        ..WorldOptions::default()
    }
}

/// Hubs named `names` linked as `links`, all.
fn world(seed: u64, names: &[&str], links: &[(&str, &str)]) -> World {
    let members: Vec<(String, ServerId)> = names
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let links: Vec<(String, String)> = links
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let net = network_config(&members, &links);
    let specs = members
        .iter()
        .map(|(name, id)| {
            let config = NodeConfig::with_defaults(name, *id, net.clone());
            SimNodeSpec {
                name: name.clone(),
                config,
            }
        })
        .collect();
    let mut w = World::with_options(seed, specs, links, options());
    w.run_for_ms(BOOT_MS + 4_000);
    w
}

fn full_mesh(seed: u64) -> World {
    world(
        seed,
        &["h1", "h2", "h3"],
        &[("h1", "h2"), ("h2", "h3"), ("h1", "h3")],
    )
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

fn oper(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = client(w, node, nick);
    w.client_send(conn, b"OPER admin secret\r\n");
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(lines.iter().any(|l| l.contains(" 381 ")), "{lines:?}");
    conn
}

/// `text` from `conn`, a while, then what `conn` received.
fn ask(w: &mut World, conn: ConnId, text: &str) -> Vec<String> {
    w.client_take_lines(conn);
    w.client_send(conn, format!("{text}\r\n").as_bytes());
    w.run_for_ms(500);
    w.client_take_lines(conn)
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

fn hashes(w: &World) -> Vec<String> {
    ["h1", "h2", "h3"]
        .iter()
        .filter_map(|n| w.snapshot(n).map(|s| s.state_hash))
        .collect()
}

#[test]
fn operator_status_is_known_on_every_server() {
    let mut w = full_mesh(11);
    oper(&mut w, "h1", "op");
    let bob = client(&mut w, "h3", "bob");
    let lines = ask(&mut w, bob, "WHOIS op");
    assert!(has(&lines, " 313 bob op :is an IRC Operator"), "{lines:?}");
    let lines = ask(&mut w, bob, "LUSERS");
    assert!(has(&lines, " 252 bob 1 :operator(s) online"), "{lines:?}");
    // -o is replicated too.
    let op = oper(&mut w, "h2", "op2");
    ask(&mut w, op, "MODE op2 -o");
    let lines = ask(&mut w, bob, "WHOIS op2");
    assert!(!has(&lines, " 313 "), "{lines:?}");
}

#[test]
fn an_operator_on_h1_kills_a_user_on_h3() {
    let mut w = full_mesh(12);
    let op = oper(&mut w, "h1", "op");
    let victim = client(&mut w, "h3", "victim");
    let witness = client(&mut w, "h2", "witness");
    for c in [victim, witness] {
        w.client_send(c, b"JOIN #c\r\n");
    }
    w.run_for_ms(500);
    w.client_take_lines(witness);
    w.client_take_lines(victim);
    let lines = ask(&mut w, op, "KILL victim :be gone");
    assert!(!has(&lines, " 481 "), "{lines:?}");
    w.run_for_ms(2_000);
    let got = w.client_take_lines(victim);
    // The sim runs with head-in-sand off: the killer is named (`HIS_KILLWHO` would show `*.simnet`).
    assert!(
        has(&got, ":op!op@10.0.0.1 KILL victim :op (be gone)"),
        "victim told: {got:?}"
    );
    assert!(
        has(
            &got,
            "ERROR :Closing Link: victim by op (Killed (op (be gone)))"
        ),
        "{got:?}"
    );
    assert!(w.client_closed(victim).is_some(), "victim closed");
    let seen = w.client_take_lines(witness);
    assert!(
        has(&seen, " QUIT :Killed (op (be gone))"),
        "witness on h2: {seen:?}"
    );
    let h = hashes(&w);
    assert!(h.windows(2).all(|p| p[0] == p[1]), "converged: {h:?}");
    for n in ["h1", "h2", "h3"] {
        let snap = w.snapshot(n).expect("node");
        assert!(
            !snap.state.users.values().any(|u| u.nick == "victim"),
            "{n} still has the victim"
        );
    }
}

/// Operator classes: an operator whose `[[oper]]` entry scopes it to h1 may KILL a user on h1 but not one on h3 (scope
/// covers where the command takes effect, the victim's server).
#[test]
fn an_operator_scoped_to_h1_kills_on_h1_only() {
    let mut w = full_mesh(13);
    let lop = client(&mut w, "h1", "lop");
    assert!(has(&ask(&mut w, lop, "OPER loc secret"), " 381 "));
    client(&mut w, "h3", "victim");
    let near = client(&mut w, "h1", "near");
    // Scoped to h1: 481 for another server's user, a kill for h1's.
    let lines = ask(&mut w, lop, "KILL victim :x");
    assert!(has(&lines, " 481 lop "), "{lines:?}");
    ask(&mut w, lop, "KILL near :x");
    w.run_for_ms(1_000);
    assert!(w.client_closed(near).is_some());
    let snap = w.snapshot("h3").expect("h3");
    assert!(snap.state.users.values().any(|u| u.nick == "victim"));
    assert!(!snap.state.users.values().any(|u| u.nick == "near"));
}

#[test]
fn wallops_reach_plus_w_operators_on_other_servers() {
    let mut w = full_mesh(14);
    let a = oper(&mut w, "h1", "alice");
    let b = oper(&mut w, "h3", "bob");
    let c = client(&mut w, "h2", "carol");
    ask(&mut w, c, "MODE carol +w");
    w.client_take_lines(b);
    let lines = ask(&mut w, a, "WALLOPS :hello opers");
    assert!(has(&lines, "WALLOPS :* hello opers"), "{lines:?}");
    w.run_for_ms(500);
    let got = w.client_take_lines(b);
    assert!(
        has(&got, ":alice!alice@") && has(&got, " WALLOPS :* hello opers"),
        "bob on h3: {got:?}"
    );
    // The sim runs with head-in-sand off: `HIS_WALLOPS` would keep carol (no operator) out.
    assert!(
        has(&w.client_take_lines(c), " WALLOPS :* hello opers"),
        "carol is +w"
    );
    ask(&mut w, a, "WALLUSERS :hello all");
    w.run_for_ms(500);
    assert!(has(&w.client_take_lines(c), " WALLOPS :$ hello all"));
}

#[test]
fn remote_stats_and_trace_travel_over_the_query_frames() {
    // A line: h1 - h2 - h3, so h3 is two hops away.
    let mut w = world(15, &["h1", "h2", "h3"], &[("h1", "h2"), ("h2", "h3")]);
    let op = oper(&mut w, "h1", "op");
    client(&mut w, "h3", "far");
    let lines = ask(&mut w, op, "STATS u h3.simnet");
    assert!(has(&lines, ":h3.simnet 242 op :Server Up "), "{lines:?}");
    assert!(
        has(&lines, ":h3.simnet 219 op u :End of /STATS report"),
        "{lines:?}"
    );
    let lines = ask(&mut w, op, "STATS mesh h3.simnet");
    assert!(has(&lines, ":h3.simnet 249 op :Node h3 "), "{lines:?}");
    let lines = ask(&mut w, op, "TRACE far");
    assert!(
        has(&lines, ":h1.simnet 200 op Link ") && has(&lines, " far h3.simnet"),
        "{lines:?}"
    );
    assert!(
        has(&lines, ":h3.simnet 205 op User default far[far@"),
        "{lines:?}"
    );
    assert!(has(&lines, ":h3.simnet 262 op :End of TRACE"), "{lines:?}");
    // An unreachable server times out: 402.
    w.partition(&[
        vec!["h1".to_string(), "h2".to_string()],
        vec!["h3".to_string()],
    ]);
    w.run_for_ms(500);
    w.client_take_lines(op);
    w.client_send(op, b"STATS u h3.simnet\r\n");
    w.run_for_ms(12_000);
    let lines = w.client_take_lines(op);
    assert!(
        has(&lines, " 402 op h3.simnet :No such server"),
        "{lines:?}"
    );
}

#[test]
fn squit_drops_a_link_and_connect_brings_it_back() {
    let mut w = full_mesh(16);
    let op = oper(&mut w, "h1", "op");
    let linked = |w: &World| w.node("h1").expect("h1").linked_peers();
    assert!(linked(&w).contains(&ServerId(2)));
    ask(&mut w, op, "SQUIT h2.simnet :maintenance");
    w.run_for_ms(2_000);
    assert!(!linked(&w).contains(&ServerId(2)), "held down");
    // h2 stays a member, reachable through h3.
    let bob = client(&mut w, "h2", "bob");
    let lines = ask(&mut w, op, "WHOIS bob");
    assert!(has(&lines, " 311 op bob "), "{lines:?}");
    let lines = ask(&mut w, op, "CONNECT h2");
    assert!(
        has(&lines, "NOTICE op :*** Connecting to h2.simnet."),
        "{lines:?}"
    );
    w.run_for_ms(5_000);
    assert!(linked(&w).contains(&ServerId(2)), "linked again");
    let lines = ask(&mut w, op, "CONNECT h2");
    assert!(
        has(&lines, "Connect: Server h2 already exists from h2.simnet"),
        "{lines:?}"
    );
    let _ = bob;
}
