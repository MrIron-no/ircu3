//! Network features of the signed config in the simulator: channel ban exceptions (`+e`) are off by default and
//! switched on and off for every node by signed configs; nick jupes (IRCu's `Jupe { nick }`, network-wide here) set by
//! a signed config are refused on every node.

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{self, NetConfig};
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_node::io::{Input, Output, RequestId};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, network_config};

const SECRET: [u8; 32] = [7; 32];
const NODES: [&str; 3] = ["a", "b", "c"];

/// Hubs a, b, c fully meshed, all pinning the admin key of [`SECRET`].
fn world(seed: u64) -> World {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let links: Vec<(String, String)> = [("a", "b"), ("a", "c"), ("b", "c")]
        .iter()
        .map(|(x, y)| (x.to_string(), y.to_string()))
        .collect();
    let net = network_config(&members, &links);
    let specs = members
        .iter()
        .map(|(name, id)| {
            let mut config = NodeConfig::with_defaults(name, *id, net.clone());
            config.admin_key = Some(netconfig::public_key(&SECRET));
            SimNodeSpec {
                name: name.clone(),
                config,
            }
        })
        .collect();
    let mut w = World::new(seed, specs, links);
    w.run_for_ms(BOOT_MS + 3_000);
    w
}

/// The network's config `version` with ban exceptions on or off.
fn config(w: &World, version: u64, on: bool) -> NetConfig {
    let mut c = w
        .node("a")
        .expect("alive")
        .network()
        .to_net_config(version, netconfig::public_key(&SECRET));
    c.features.ban_exceptions = on;
    c
}

/// Proposes config `version` on `node` and lets it spread.
fn propose(w: &mut World, node: &str, version: u64, on: bool) {
    let c = config(w, version, on);
    propose_config(w, node, c);
    for n in NODES {
        assert_eq!(w.server(n).expect("alive").ban_exceptions(), on, "{n}");
    }
}

/// Proposes the signed config `c` on `node` and lets it spread.
fn propose_config(w: &mut World, node: &str, c: NetConfig) {
    let version = c.version;
    let request = RequestId((1 << 40) + version);
    w.input(
        node,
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
        "config {version} not accepted: {:?}",
        w.outputs_for(request)
    );
}

/// Opens and registers `nick` on `node`; returns the conn and its welcome lines.
fn client(w: &mut World, node: &str, nick: &str) -> (ConnId, Vec<String>) {
    let conn = w.client_open(node);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n").as_bytes(),
    );
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
    (conn, lines)
}

fn cmd(w: &mut World, conn: ConnId, text: &str) -> Vec<String> {
    w.client_take_lines(conn);
    w.client_send(conn, format!("{text}\r\n").as_bytes());
    w.run_for_ms(1_000);
    w.client_take_lines(conn)
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

fn joined(w: &World, node: &str, nick: &str) -> bool {
    let state = w.server(node).expect("alive").state();
    state.channels.get("#c").is_some_and(|c| {
        c.members
            .keys()
            .any(|s| state.users.get(s).is_some_and(|u| u.nick == nick))
    })
}

#[test]
fn ban_exceptions_are_off_by_default_and_toggled_by_signed_configs() {
    let mut w = world(3);
    let (op, welcome) = client(&mut w, "a", "op");
    assert!(!has(&welcome, "EXCEPTS"), "{welcome:?}");
    assert!(has(&welcome, " CHANMODES=b,k,l,imnpst"), "{welcome:?}");
    let (guest, _) = client(&mut w, "c", "guest");
    cmd(&mut w, op, "JOIN #c");
    cmd(&mut w, op, "MODE #c +b *!*@*");
    // Off: `+e` is an unknown mode on every node and the ban holds.
    assert!(has(&cmd(&mut w, op, "MODE #c +e guest"), " 472 op e "));
    cmd(&mut w, guest, "JOIN #c");
    assert!(!joined(&w, "a", "guest"));

    // Config v1 turns ban exceptions on for the whole network.
    propose(&mut w, "b", 1, true);
    let (_, welcome) = client(&mut w, "b", "late");
    assert!(
        has(&welcome, " CHANMODES=be,k,l,imnpst") && has(&welcome, " EXCEPTS=e "),
        "{welcome:?}"
    );
    assert!(has(
        &cmd(&mut w, op, "MODE #c +e guest"),
        "MODE #c +e guest!*@*"
    ));
    cmd(&mut w, guest, "JOIN #c");
    for n in NODES {
        assert!(joined(&w, n, "guest"), "{n}: the except lets guest in");
    }
    cmd(&mut w, guest, "PART #c");

    // Config v2 turns them off again: the entry is kept but exempts nobody.
    propose(&mut w, "c", 2, false);
    cmd(&mut w, guest, "JOIN #c");
    for n in NODES {
        assert!(!joined(&w, n, "guest"), "{n}: banned again");
        let state = w.server(n).expect("alive").state();
        assert_eq!(state.channels["#c"].excepts.len(), 1, "{n}: entry kept");
    }
    let first = w.snapshot("a").expect("alive").state_hash;
    for n in NODES {
        assert_eq!(w.snapshot(n).expect("alive").state_hash, first, "{n}");
    }
}

/// A signed config adding a nick jupe (`m_nick.c` 184-191: `433` for a juped nick, case-insensitive per `hash.c`
/// `isNickJuped`) refuses that nick on every node, at registration and on a nick change; a user already holding it
/// keeps it (IRCu does not kill on rehash); a later config without it frees it everywhere.
#[test]
fn a_signed_nick_jupe_is_refused_on_every_node() {
    let mut w = world(5);
    let (holder, _) = client(&mut w, "a", "Keeper");
    let (changer, _) = client(&mut w, "b", "changer");
    let mut c = config(&w, 1, false);
    c.nick_jupes = vec!["X".into(), "keeper".into()];
    propose_config(&mut w, "c", c);
    for n in NODES {
        let state = w.server(n).expect("alive").state();
        assert!(ircu3_core::rules::is_nick_juped(state, "x"), "{n}");
        assert!(
            state.users.values().any(|u| u.nick == "Keeper"),
            "{n}: the holder keeps its nick"
        );
    }
    for n in NODES {
        let conn = w.client_open(n);
        w.client_send(conn, b"NICK x\r\nUSER x 0 * :x\r\n");
        w.run_for_ms(500);
        let lines = w.client_take_lines(conn);
        assert!(
            has(&lines, " 433 * x :Nickname is already in use."),
            "{n}: {lines:?}"
        );
        assert!(!has(&lines, " 001 "), "{n}: {lines:?}");
    }
    assert!(has(
        &cmd(&mut w, changer, "NICK X"),
        " 433 changer X :Nickname is already in use."
    ));
    assert!(has(
        &cmd(&mut w, holder, "NICK Keeper"),
        " 433 Keeper Keeper :Nickname is already in use."
    ));

    let mut c = config(&w, 2, false);
    c.nick_jupes.clear();
    propose_config(&mut w, "a", c);
    let (_, welcome) = client(&mut w, "c", "x");
    assert!(has(&welcome, " 001 x "), "{welcome:?}");
    let first = w.snapshot("a").expect("alive").state_hash;
    for n in NODES {
        assert_eq!(w.snapshot(n).expect("alive").state_hash, first, "{n}");
    }
}
