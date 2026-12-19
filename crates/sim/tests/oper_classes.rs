//! Network-wide operator classes across the simulated mesh: a class edit by a signed
//! network config takes effect on every server without a new `OPER`, and a config that removes the class de-opers its
//! `OPER` grants everywhere (the operator's own server shows it `MODE -o`).

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{self, NetConfig};
use ircu3_core::privs::Priv;
use ircu3_irc::oper::OperBlock;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_node::io::{Input, RequestId};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, network_config, seed_range_capped};

const SECRET: [u8; 32] = [7; 32];
const NODES: [&str; 3] = ["h1", "h2", "h3"];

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
        ..WorldOptions::default()
    }
}

fn links() -> Vec<(String, String)> {
    [("h1", "h2"), ("h2", "h3"), ("h1", "h3")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn config(name: &str, id: u32) -> NodeConfig {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let mut c = NodeConfig::with_defaults(name, ServerId(id), network_config(&members, &links()));
    c.admin_key = Some(netconfig::public_key(&SECRET));
    c
}

/// Signed network config `version` with the default classes, edited by `edit`.
fn net(version: u64, edit: impl FnOnce(&mut NetConfig)) -> NetConfig {
    let mut c = config("h1", 1)
        .network
        .to_net_config(version, netconfig::public_key(&SECRET));
    edit(&mut c);
    c
}

fn propose(w: &mut World, config: NetConfig) {
    let version = config.version;
    w.input(
        "h2",
        Input::ProposeNetworkConfig {
            request: RequestId(1 << 40 | version),
            signature: config.sign(&SECRET),
            config,
            expect_head: None,
        },
    )
    .expect("h2 exists");
    w.run_for_ms(1_000);
    for n in NODES {
        let snap = w.snapshot(n).expect("alive");
        assert_eq!(
            snap.state.network.as_ref().map(|c| c.version),
            Some(version),
            "{n}"
        );
    }
}

fn world(seed: u64) -> World {
    let specs = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, id)| SimNodeSpec {
            name: n.to_string(),
            config: config(n, id),
        })
        .collect();
    let mut w = World::with_options(seed, specs, links(), options());
    w.run_for_ms(BOOT_MS + 4_000);
    propose(&mut w, net(1, |_| {}));
    w
}

fn send(w: &mut World, c: ConnId, text: &str) {
    w.client_send(c, format!("{text}\r\n").as_bytes());
}

fn client(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = w.client_open(node);
    send(
        w,
        conn,
        &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
    );
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(
        lines.iter().any(|l| l.contains(" 001 ")),
        "{nick}: {lines:?}"
    );
    conn
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

fn assert_converged(w: &World, seed: u64) {
    let hashes: Vec<String> = NODES
        .iter()
        .filter_map(|n| w.snapshot(n).map(|s| s.state_hash))
        .collect();
    assert!(
        hashes.windows(2).all(|p| p[0] == p[1]),
        "seed {seed}: converged {hashes:?}"
    );
}

#[test]
fn a_class_edit_takes_effect_everywhere_without_reoper() {
    for seed in seed_range_capped(3) {
        let mut w = world(seed);
        let op = client(&mut w, "h1", "op");
        send(&mut w, op, "OPER admin secret");
        w.run_for_ms(500);
        assert!(has(&w.client_take_lines(op), " 381 "), "seed {seed}");
        let victim = client(&mut w, "h3", "victim");
        // The class loses KILL (signed on h2): the operator on h1 is refused at once.
        propose(
            &mut w,
            net(2, |c| {
                let oper = c.oper_classes.iter_mut().find(|k| k.name == "oper");
                oper.expect("default class").privs.clear(Priv::Kill);
            }),
        );
        send(&mut w, op, "KILL victim :x");
        w.run_for_ms(500);
        assert!(has(&w.client_take_lines(op), " 481 op "), "seed {seed}");
        send(&mut w, op, "PRIVS");
        w.run_for_ms(200);
        let privs = w.client_take_lines(op);
        assert!(
            has(&privs, " 270 op op :") && !has(&privs, " KILL "),
            "seed {seed}: {privs:?}"
        );
        // KILL comes back, scoped to h3: the victim on h3 can be killed.
        propose(
            &mut w,
            net(3, |c| {
                let oper = c.oper_classes.iter_mut().find(|k| k.name == "oper");
                oper.expect("default class").scope =
                    ircu3_core::oper::OperScope::Servers(vec![ServerId(3)]);
            }),
        );
        send(&mut w, op, "KILL victim :x");
        w.run_for_ms(1_000);
        assert!(w.client_closed(victim).is_some(), "seed {seed}: killed");
        assert_converged(&w, seed);
        // The class goes: the OPER grant is removed on every node; h1 shows the operator `MODE -o`.
        w.client_take_lines(op);
        propose(
            &mut w,
            net(4, |c| c.oper_classes.retain(|k| k.name != "oper")),
        );
        w.run_for_ms(500);
        let lines = w.client_take_lines(op);
        assert!(has(&lines, " MODE op :-o"), "seed {seed}: {lines:?}");
        for n in NODES {
            let state = w.snapshot(n).expect("alive").state;
            let u = state.users.values().find(|u| u.nick == "op").expect("op");
            assert_eq!(u.oper, None, "seed {seed}: {n}");
        }
        assert_converged(&w, seed);
    }
}
