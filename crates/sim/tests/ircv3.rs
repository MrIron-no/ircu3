//! The IRCv3 extras of across the simulated mesh, switched on by the signed network config
//! (`NetFeatures`, all off by default): a `SETNAME` on one server reaches `setname` clients of the others; `MONITOR`
//! on one server follows a user of another server signing on, changing nick, being split away, coming back with the
//! heal and quitting; a bot (`+B`) of one server is shown as one (WHOIS `335`, WHO `B`, the `bot` tag) on the others.

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{self, NetFeatures};
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_node::io::{Input, RequestId};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, network_config, seed_range_capped};

const SECRET: [u8; 32] = [7; 32];
const PROPOSAL: RequestId = RequestId(1 << 40);
const NODES: [&str; 3] = ["h1", "h2", "h3"];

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
    // What clients see of a split, IRCu's way: the Netsplit right after the Partition, not after the stage 2 timer.
    c.netsplit_delay_ms = Some(0);
    c
}

/// Three fully meshed hubs with a signed network config switching on `features`.
fn world(seed: u64, features: NetFeatures) -> World {
    let specs = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, id)| SimNodeSpec {
            name: n.to_string(),
            config: config(n, id),
        })
        .collect();
    let mut w = World::new(seed, specs, links());
    w.run_for_ms(BOOT_MS + 4_000);
    let mut net = config("h1", 1)
        .network
        .to_net_config(1, netconfig::public_key(&SECRET));
    net.features = features;
    w.input(
        "h1",
        Input::ProposeNetworkConfig {
            request: PROPOSAL,
            signature: net.sign(&SECRET),
            config: net,
            expect_head: None,
        },
    )
    .expect("h1 exists");
    w.run_for_ms(1_000);
    for n in NODES {
        let snap = w.snapshot(n).expect("alive");
        assert_eq!(
            snap.state.network.as_ref().map(|c| c.features),
            Some(features),
            "seed {seed}: {n}"
        );
    }
    w
}

fn send(w: &mut World, c: ConnId, text: &str) {
    w.client_send(c, format!("{text}\r\n").as_bytes());
}

/// `nick` registered on `node`, with `caps` negotiated if not empty; the welcome is consumed.
fn client(w: &mut World, node: &str, nick: &str, caps: &str) -> ConnId {
    let conn = w.client_open(node);
    let cap = if caps.is_empty() {
        String::new()
    } else {
        format!("CAP LS 302\r\nCAP REQ :{caps}\r\n")
    };
    let end = if caps.is_empty() { "" } else { "\r\nCAP END" };
    send(
        w,
        conn,
        &format!("{cap}NICK {nick}\r\nUSER {nick} 0 * :Real {nick}{end}"),
    );
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(
        lines.iter().any(|l| l.contains(" 001 ")),
        "{nick}: {lines:?}"
    );
    conn
}

fn cmd(w: &mut World, c: ConnId, text: &str) -> Vec<String> {
    w.client_take_lines(c);
    send(w, c, text);
    w.run_for_ms(1_000);
    w.client_take_lines(c)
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
fn setname_reaches_other_servers() {
    for seed in seed_range_capped(3) {
        let mut w = world(
            seed,
            NetFeatures {
                setname: true,
                ..NetFeatures::default()
            },
        );
        let alice = client(&mut w, "h1", "alice", "setname");
        let bob = client(&mut w, "h2", "bob", "setname");
        let carol = client(&mut w, "h3", "carol", "");
        for c in [alice, bob, carol] {
            send(&mut w, c, "JOIN #c");
        }
        w.run_for_ms(1_000);
        for c in [alice, bob, carol] {
            w.client_take_lines(c);
        }
        let own = cmd(&mut w, alice, "SETNAME :Alice Liddell");
        assert!(
            has(&own, ":alice!alice@") && has(&own, " SETNAME :Alice Liddell"),
            "seed {seed}: {own:?}"
        );
        let seen = w.client_take_lines(bob);
        assert!(
            seen.iter()
                .any(|l| l.starts_with(":alice!alice@") && l.ends_with(" SETNAME :Alice Liddell")),
            "seed {seed}: {seen:?}"
        );
        assert!(
            !has(&w.client_take_lines(carol), "SETNAME"),
            "seed {seed}: no capability, no line"
        );
        for n in NODES {
            let snap = w.snapshot(n).expect("alive");
            assert!(
                snap.state
                    .users
                    .values()
                    .any(|u| u.nick == "alice" && u.realname == "Alice Liddell"),
                "seed {seed}: {n}"
            );
        }
        let whois = cmd(&mut w, carol, "WHOIS alice");
        assert!(has(&whois, " :Alice Liddell"), "seed {seed}: {whois:?}");
        assert_converged(&w, seed);
    }
}

#[test]
fn monitor_follows_users_of_other_servers() {
    for seed in seed_range_capped(3) {
        let mut w = world(
            seed,
            NetFeatures {
                monitor: true,
                ..NetFeatures::default()
            },
        );
        let watcher = client(&mut w, "h1", "watcher", "");
        assert!(
            has(
                &cmd(&mut w, watcher, "MONITOR + bob,robert"),
                " 731 watcher :bob,robert"
            ),
            "seed {seed}"
        );
        let bob = client(&mut w, "h3", "bob", "");
        w.run_for_ms(1_000);
        let on = w.client_take_lines(watcher);
        assert!(
            on.iter()
                .any(|l| l.contains(" 730 watcher :bob!bob@") && !l.contains(',')),
            "seed {seed}: {on:?}"
        );
        cmd(&mut w, bob, "NICK robert");
        w.run_for_ms(1_000);
        let renamed = w.client_take_lines(watcher);
        assert!(
            has(&renamed, " 730 watcher :robert!bob@") && has(&renamed, " 731 watcher :bob"),
            "seed {seed}: {renamed:?}"
        );
        // h3 split away: robert is offline to h1's clients, and back online at the heal.
        w.partition(&[
            vec!["h1".to_string(), "h2".to_string()],
            vec!["h3".to_string()],
        ]);
        w.run_for_ms(10_000);
        let split = w.client_take_lines(watcher);
        assert!(
            has(&split, " 731 watcher :robert"),
            "seed {seed}: {split:?}"
        );
        w.heal();
        w.run_for_ms(15_000);
        let healed = w.client_take_lines(watcher);
        assert!(
            has(&healed, " 730 watcher :robert!bob@"),
            "seed {seed}: {healed:?}"
        );
        send(&mut w, bob, "QUIT :bye");
        w.run_for_ms(1_000);
        let gone = w.client_take_lines(watcher);
        assert!(has(&gone, " 731 watcher :robert"), "seed {seed}: {gone:?}");
        assert_converged(&w, seed);
    }
}

#[test]
fn a_bot_of_another_server_is_shown_as_one() {
    for seed in seed_range_capped(3) {
        let mut w = world(
            seed,
            NetFeatures {
                bot_mode: true,
                ..NetFeatures::default()
            },
        );
        let robo = client(&mut w, "h2", "robo", "");
        let bob = client(&mut w, "h1", "bob", "message-tags");
        assert!(
            has(&cmd(&mut w, robo, "MODE robo +B"), " MODE robo :+B"),
            "seed {seed}"
        );
        let whois = cmd(&mut w, bob, "WHOIS robo");
        assert!(
            has(&whois, " 335 bob robo :is a Bot on "),
            "seed {seed}: {whois:?}"
        );
        let who = cmd(&mut w, bob, "WHO robo");
        assert!(
            who.iter()
                .any(|l| l.contains(" 352 bob ") && l.contains(" HB :")),
            "seed {seed}: {who:?}"
        );
        cmd(&mut w, robo, "PRIVMSG bob :beep");
        w.run_for_ms(500);
        let got = w.client_take_lines(bob);
        assert!(
            got.iter()
                .any(|l| l.starts_with("@bot;") && l.ends_with(" PRIVMSG bob :beep")),
            "seed {seed}: {got:?}"
        );
        assert_converged(&w, seed);
    }
}
