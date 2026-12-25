//! Operators and server notices over the simulated mesh: each server derives its notices from what it sees
//! so an operator on h1 hears of other servers' clients, nick changes, links, junctions and breaks,
//! restarts, network configs, rules activations, partitions and merges without any notice crossing the mesh. Operator
//! status survives a hot-reload handover.

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig;
use ircu3_core::rules;
use ircu3_irc::oper::OperBlock;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_node::io::{Input, Output, RequestId};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, network_config};

const SECRET: [u8; 32] = [9; 32];
/// `SNO_CONNEXIT | SNO_NICKCHG | SNO_REMOTECONNEXIT | SNO_MESH` on top of the operator default.
const MASK: &str = "+1851392";

fn options() -> WorldOptions {
    WorldOptions {
        opers: vec![OperBlock {
            name: "admin".into(),
            password_hash: "secret".into(),
            hosts: vec!["*@*".into()],
            class: "oper".into(),
            scope: None,
            cert_sha256: Vec::new(),
        }],
        connexit_notices: true,
        ..WorldOptions::default()
    }
}

/// Fully meshed hubs named `names`, pinning [`SECRET`]'s admin key, node `i` advertising `max(i)`.
fn world(seed: u64, names: &[&str], max: impl Fn(usize) -> u16) -> World {
    let members: Vec<(String, ServerId)> = names
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let mut links = Vec::new();
    for a in 0..names.len() {
        for b in a + 1..names.len() {
            links.push((names[a].to_string(), names[b].to_string()));
        }
    }
    let net = network_config(&members, &links);
    let specs = members
        .iter()
        .enumerate()
        .map(|(i, (name, id))| {
            let mut config = NodeConfig::with_defaults(name, *id, net.clone());
            config.admin_key = Some(netconfig::public_key(&SECRET));
            config.max_rules_version = max(i);
            config.allow_unreleased_rules = config.max_rules_version > rules::SUPPORTED_MAX_RULES;
            // A server that dies shows its users quitting at once here (the Netsplit right after the Partition), not
            // after the stage 2 timer.
            config.netsplit_delay_ms = Some(0);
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

/// An operator on `node` listening to [`MASK`].
fn oper(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = client(w, node, nick);
    w.client_send(
        conn,
        format!("OPER admin secret\r\nMODE {nick} +s {MASK}\r\n").as_bytes(),
    );
    w.run_for_ms(100);
    let lines = w.client_take_lines(conn);
    assert!(lines.iter().any(|l| l.contains(" 381 ")), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains(" 008 ")), "{lines:?}");
    conn
}

/// The server notices `conn` received since the last call (text after `*** Notice -- `).
fn notices(w: &mut World, conn: ConnId) -> Vec<String> {
    w.client_take_lines(conn)
        .iter()
        .filter_map(|l| {
            l.split_once(" NOTICE * :*** Notice -- ")
                .map(|(_, t)| t.to_string())
        })
        .collect()
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l == needle)
}

#[test]
fn an_operator_hears_of_the_whole_mesh() {
    let names = ["h1", "h2", "h3"];
    let mut w = world(1, &names, |_| rules::SUPPORTED_MAX_RULES);
    let op = oper(&mut w, "h1", "op");
    notices(&mut w, op);

    // Other servers' clients and nick changes; local ones with IRCu's texts.
    let bob = client(&mut w, "h2", "bob");
    let n = notices(&mut w, op);
    assert!(
        has(
            &n,
            "Remote client connecting: bob (bob@10.0.0.2) [Real bob] <h2.simnet>"
        ),
        "{n:?}"
    );
    let carol = client(&mut w, "h1", "carol");
    let n = notices(&mut w, op);
    assert!(
        n.iter()
            .any(|t| t.starts_with("Client connecting: carol (carol@")),
        "{n:?}"
    );
    w.client_send(bob, b"NICK robert\r\n");
    w.run_for_ms(500);
    let n = notices(&mut w, op);
    assert!(
        has(
            &n,
            "Nick change: From bob to robert [bob@10.0.0.2] <h2.simnet>"
        ),
        "{n:?}"
    );
    w.client_send(bob, b"QUIT :bye\r\n");
    w.client_send(carol, b"QUIT :later\r\n");
    w.run_for_ms(500);
    let n = notices(&mut w, op);
    assert!(
        has(
            &n,
            "Remote client exiting: robert (bob@10.0.0.2) [Quit: bye] <h2.simnet>"
        ),
        "{n:?}"
    );
    assert!(
        n.iter()
            .any(|t| t.starts_with("Client exiting: carol (carol@") && t.contains("[Quit: later]")),
        "{n:?}"
    );

    // A link of h1 drops and comes back: h2 stays visible through h3.
    w.link_down("h1", "h2");
    w.run_for_ms(3_000);
    let n = notices(&mut w, op);
    assert_eq!(n, vec!["Link with h2.simnet closed.".to_string()]);
    w.link_up("h1", "h2");
    w.run_for_ms(3_000);
    let n = notices(&mut w, op);
    assert_eq!(n[0], "Link with h2.simnet established.", "{n:?}");
    assert!(
        n.iter()
            .all(|t| t.contains("h2.simnet") && !t.starts_with("Net ")),
        "only the link's stages: {n:?}"
    );

    // h3 dies with a client: a net break (no per-client exits), then its restart is a junction.
    client(&mut w, "h3", "dave");
    notices(&mut w, op);
    w.kill("h3");
    w.run_for_ms(5_000);
    let n = notices(&mut w, op);
    assert!(
        has(&n, "Net break: h1.simnet h3.simnet (no longer visible)"),
        "{n:?}"
    );
    assert!(has(&n, "Link with h3.simnet closed."), "{n:?}");
    assert!(!n.iter().any(|t| t.contains("dave")), "{n:?}");
    let config = w.node("h1").expect("alive").config().clone();
    let mut h3 = config.clone();
    h3.server_name = "h3".into();
    h3.server_id = ServerId(3);
    w.restart("h3", h3);
    w.run_for_ms(8_000);
    let n = notices(&mut w, op);
    assert!(has(&n, "Net junction: h1.simnet h3.simnet"), "{n:?}");
    assert!(has(&n, "Link with h3.simnet established."), "{n:?}");
    assert!(has(&n, "Server h3.simnet restarted"), "{n:?}");

    // A signed network config.
    let c = w
        .node("h1")
        .expect("alive")
        .network()
        .to_net_config(1, netconfig::public_key(&SECRET));
    let request = RequestId((1 << 40) + 1);
    w.input(
        "h2",
        Input::ProposeNetworkConfig {
            request,
            signature: c.sign(&SECRET),
            config: c,
            expect_head: None,
        },
    )
    .expect("known node");
    w.run_for_ms(3_000);
    assert!(
        w.outputs_for(request)
            .iter()
            .any(|o| matches!(o, Output::Created { .. })),
        "{:?}",
        w.outputs_for(request)
    );
    let n = notices(&mut w, op);
    assert!(
        has(
            &n,
            "Network config version 1 applied; members added: h1 h2 h3"
        ),
        "{n:?}"
    );

    // A hot-reload handover keeps the operator and its mask.
    w.handover("h1").expect("handover");
    w.client_send(op, b"MODE op\r\n");
    w.run_for_ms(100);
    let lines = w.client_take_lines(op);
    assert!(
        lines.iter().any(|l| l.ends_with(" 221 op +owsg")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains(" 008 op 1857293 ")),
        "{lines:?}"
    );
    client(&mut w, "h2", "erin");
    let n = notices(&mut w, op);
    assert!(
        n.iter()
            .any(|t| t.starts_with("Remote client connecting: erin ")),
        "{n:?}"
    );
}

/// IRCu notices only its own clients' `OPER`. Another server's user gaining or losing operator status is an ircu3
/// extra, on the opt-in `SNO_REMOTECONNEXIT`: an operator with the default mask hears nothing of it.
#[test]
fn remote_operator_changes_are_opt_in() {
    let names = ["h1", "h2"];
    let mut w = world(3, &names, |_| rules::SUPPORTED_MAX_RULES);
    let listening = oper(&mut w, "h1", "op");
    let default = client(&mut w, "h1", "plain");
    w.client_send(default, b"OPER admin secret\r\n");
    w.run_for_ms(100);
    notices(&mut w, listening);
    notices(&mut w, default);
    let bob = client(&mut w, "h2", "bob");
    w.client_send(bob, b"OPER admin secret\r\n");
    w.run_for_ms(500);
    let n = notices(&mut w, listening);
    assert!(
        has(&n, "bob (bob@10.0.0.3) is now operator <h2.simnet>"),
        "{n:?}"
    );
    w.client_send(bob, b"MODE bob -o\r\n");
    w.run_for_ms(500);
    let n = notices(&mut w, listening);
    assert!(
        has(&n, "bob (bob@10.0.0.3) is no longer operator <h2.simnet>"),
        "{n:?}"
    );
    let n = notices(&mut w, default);
    assert!(!n.iter().any(|t| t.contains("operator")), "{n:?}");
}

#[test]
fn rules_activation_partition_and_merge_are_mesh_notices() {
    let names = ["n1", "n2", "n3"];
    // n3 holds the network at rules 1 until it restarts able to run the next ones.
    let (released, next) = (rules::INITIAL_RULES, rules::UNRELEASED_MAX_RULES);
    let mut w = world(2, &names, |i| if i == 2 { released } else { next });
    assert_eq!(w.node("n1").expect("alive").state().rules_version, released);
    let op = oper(&mut w, "n1", "op");
    notices(&mut w, op);
    let mut n3 = w.node("n3").expect("alive").config().clone();
    n3.max_rules_version = next;
    n3.allow_unreleased_rules = next > rules::SUPPORTED_MAX_RULES;
    w.restart("n3", n3);
    w.run_for_ms(10_000);
    assert_eq!(w.node("n1").expect("alive").state().rules_version, next);
    let n = notices(&mut w, op);
    assert!(
        has(&n, &format!("Network rules version {next} activated")),
        "{n:?}"
    );

    w.partition(&[
        vec!["n1".to_string(), "n2".to_string()],
        vec!["n3".to_string()],
    ]);
    w.run_for_ms(10_000);
    let n = notices(&mut w, op);
    assert!(
        has(
            &n,
            "Partition: this branch continues with n1.simnet n2.simnet"
        ),
        "{n:?}"
    );
    assert!(
        has(&n, "Net break: n1.simnet n3.simnet (no longer visible)"),
        "{n:?}"
    );
    w.heal();
    w.run_for_ms(20_000);
    let n = notices(&mut w, op);
    assert!(
        has(
            &n,
            "Merge: this branch now spans n1.simnet n2.simnet n3.simnet"
        ),
        "{n:?}"
    );
    assert!(has(&n, "Net junction: n1.simnet n3.simnet"), "{n:?}");
}

/// Where `prefix` first starts a line of `lines`.
fn at(lines: &[String], prefix: &str) -> usize {
    lines
        .iter()
        .position(|t| t.starts_with(prefix))
        .unwrap_or_else(|| panic!("no {prefix:?} in {lines:?}"))
}

/// The stages of the link to `peer` among `lines`, in order: established, its handshake, then synced both ways.
fn assert_link_stages(lines: &[String], peer: &str, ready: bool) {
    let established = at(lines, &format!("Link with {peer} established."));
    let state = if ready { "ready" } else { "joining" };
    let handshake = at(lines, &format!("Handshake with {peer} complete: "));
    assert!(
        lines[handshake].ends_with(&format!(", {peer} is {state}.")),
        "{lines:?}"
    );
    let from = at(lines, &format!("Synced from {peer}: "));
    let to = at(lines, &format!("{peer} synced from us: "));
    assert!(
        established < handshake && handshake < from && handshake < to,
        "{lines:?}"
    );
    for prefix in [
        format!("Link with {peer} established."),
        format!("Handshake with {peer} "),
        format!("Synced from {peer}: "),
        format!("{peer} synced from us: "),
    ] {
        assert_eq!(
            lines.iter().filter(|t| t.starts_with(&prefix)).count(),
            1,
            "{prefix:?} once: {lines:?}"
        );
    }
}

/// A server that restarts joins again: an operator elsewhere sees its link's stages in order (it joins, so it is not
/// ready at the handshake), and the joining server, which has no client yet, logs that it became ready once it
/// synced. After a heal the stages come again for every link that came back, with the Partition and the Merge on
/// `SNO_NETWORK`.
#[test]
fn link_stages_come_in_order_on_a_join_and_after_a_heal() {
    let names = ["h1", "h2", "h3"];
    let mut w = world(4, &names, |_| rules::SUPPORTED_MAX_RULES);
    let op = oper(&mut w, "h1", "op");
    client(&mut w, "h2", "bob");
    notices(&mut w, op);

    let config = w.node("h3").expect("alive").config().clone();
    w.restart("h3", config);
    w.run_for_ms(8_000);
    let n = notices(&mut w, op);
    assert!(has(&n, "Link with h3.simnet closed."), "{n:?}");
    let reopened = at(&n, "Link with h3.simnet established.");
    assert_link_stages(&n[reopened..], "h3.simnet", false);
    let logs: Vec<&str> = w
        .host_controls("h3")
        .iter()
        .filter_map(|o| match o {
            ircu3_irc::server::ServerOutput::Log { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        logs.iter()
            .any(|t| t.starts_with("This server is ready: joined with ")),
        "{logs:?}"
    );

    // Past the minute in which a second close of h3's link would be held back (a flapping link).
    w.run_for_ms(60_000);
    notices(&mut w, op);
    w.partition(&[vec!["h1".into()], vec!["h2".into(), "h3".into()]]);
    w.run_for_ms(10_000);
    let n = notices(&mut w, op);
    assert!(
        has(&n, "Partition: this branch continues with h1.simnet"),
        "{n:?}"
    );
    for peer in ["h2.simnet", "h3.simnet"] {
        assert!(
            n.iter()
                .any(|t| t.starts_with(&format!("Link with {peer} closed"))),
            "{n:?}"
        );
    }
    w.heal();
    w.run_for_ms(15_000);
    let n = notices(&mut w, op);
    for peer in ["h2.simnet", "h3.simnet"] {
        assert_link_stages(&n, peer, true);
    }
    assert!(
        n.iter()
            .any(|t| t.starts_with("Merge: this branch now spans ")),
        "{n:?}"
    );
}
