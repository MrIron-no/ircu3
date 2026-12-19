//! IRCu parity of user rules across the mesh in the simulator: user mode `+i` is replicated, so WHO, NAMES and
//! LUSERS on every node respect another node's `+i` users, as IRCu's do; the nick length is IRCu's 12 everywhere
//! until a signed network config changes it for every node; a client that pipelines its first commands behind
//! `NICK`/`USER`/`CAP END` sees them run registered, as with IRCu's synchronous registration.

use std::net::IpAddr;

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig;
use ircu3_core::rules;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_node::io::{Input, Output, RequestId};
use ircu3_sim::{
    BOOT_MS, SimLookup, SimNodeSpec, World, WorldOptions, network_config, sim_client_ip,
};

const SECRET: [u8; 32] = [7; 32];
const NODES: [&str; 3] = ["a", "b", "c"];

/// Hubs a, b, c fully meshed, all pinning the admin key of [`SECRET`].
fn world(seed: u64) -> World {
    world_with(seed, WorldOptions::default())
}

/// [`world`] with `options`.
fn world_with(seed: u64, options: WorldOptions) -> World {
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
    let mut w = World::with_options(seed, specs, links, options);
    w.run_for_ms(BOOT_MS + 3_000);
    w
}

/// Opens and registers `nick` on `node` with `USER <nick> <mode> * :<nick>`; returns the conn and its welcome lines.
fn client(w: &mut World, node: &str, nick: &str, mode: &str) -> (ConnId, Vec<String>) {
    let conn = w.client_open(node);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} {mode} * :{nick}\r\n").as_bytes(),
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

/// Proposes config `version` with nick length `nicklen` on `node` and lets it spread to every node.
fn propose_nicklen(w: &mut World, node: &str, version: u64, nicklen: u8) {
    let mut c = w
        .node("a")
        .expect("alive")
        .network()
        .to_net_config(version, netconfig::public_key(&SECRET));
    c.limits.nicklen = nicklen;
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
    for n in NODES {
        let state = w.server(n).expect("alive").state();
        assert_eq!(rules::nicklen(state), usize::from(nicklen), "{n}");
    }
}

#[test]
fn nick_length_is_ircu_default_and_set_network_wide_by_the_signed_config() {
    let mut w = world(9);
    // IRCu's defaults: NICKLEN=12, MAXNICKLEN=15; longer nicks are cut on every node.
    let (alice, welcome) = client(&mut w, "a", "alice", "0");
    // The two tokens may fall on different 005 lines.
    assert!(
        has(&welcome, " NICKLEN=12 ") && has(&welcome, " MAXNICKLEN=15 "),
        "{welcome:?}"
    );
    cmd(&mut w, alice, "NICK abcdefghijklmnopq");
    let nick_on = |w: &World, n: &str| -> Vec<String> {
        let state = w.server(n).expect("alive").state();
        state.users.values().map(|u| u.nick.clone()).collect()
    };
    for n in NODES {
        assert_eq!(nick_on(&w, n), ["abcdefghijkl"], "{n}");
    }
    // A config signed on b raises it to 15 for every node: a client of c may take a 15-byte nick.
    propose_nicklen(&mut w, "b", 1, 15);
    let (carol, welcome) = client(&mut w, "c", "carol", "0");
    // The two tokens may fall on different 005 lines.
    assert!(
        has(&welcome, " NICKLEN=15 ") && has(&welcome, " MAXNICKLEN=15 "),
        "{welcome:?}"
    );
    cmd(&mut w, carol, "NICK zyxwvutsrqponmlk");
    for n in NODES {
        let mut nicks = nick_on(&w, n);
        nicks.sort();
        assert_eq!(nicks, ["abcdefghijkl", "zyxwvutsrqponml"], "{n}");
    }
    // Every node shows the 15-byte nick, even after the limit is lowered again.
    propose_nicklen(&mut w, "a", 2, 12);
    assert!(has(&cmd(&mut w, alice, "WHOIS zyxwvutsrqponml"), " 311 "));
    let first = w.snapshot("a").expect("alive").state_hash;
    for n in NODES {
        assert_eq!(w.snapshot(n).expect("alive").state_hash, first, "{n}");
    }
}

#[test]
fn invisible_users_are_hidden_on_every_node() {
    let mut w = world(5);
    // `USER … 8 …` registers alice with +i (IRCu `m_user`, bit 8).
    let (alice, _) = client(&mut w, "a", "alice", "8");
    let (bob, _) = client(&mut w, "b", "bob", "0");
    let (carol, _) = client(&mut w, "c", "carol", "0");
    w.run_for_ms(1_000);
    for n in NODES {
        let state = w.server(n).expect("alive").state();
        let inv: Vec<&str> = state
            .users
            .values()
            .filter(|u| u.invisible)
            .map(|u| u.nick.as_str())
            .collect();
        assert_eq!(inv, ["alice"], "{n}");
    }
    // Strangers on other servers: alice is left out of WHO and NAMES, and counted as invisible.
    cmd(&mut w, alice, "JOIN #x");
    let who = cmd(&mut w, bob, "WHO *");
    assert!(!has(&who, " alice "), "{who:?}");
    assert!(has(&who, " carol "), "{who:?}");
    let names = cmd(&mut w, carol, "NAMES #x");
    assert!(!has(&names, "alice"), "{names:?}");
    let lusers = cmd(&mut w, carol, "LUSERS");
    assert!(
        has(&lusers, ":There are 2 users and 1 invisible on 3 servers"),
        "{lusers:?}"
    );
    // Sharing a channel shows her (IRCu: a common channel makes a +i user visible).
    cmd(&mut w, bob, "JOIN #x");
    assert!(has(&cmd(&mut w, bob, "WHO *"), " alice "));
    // -i on her server reaches the others.
    assert!(has(&cmd(&mut w, alice, "MODE alice -i"), "MODE alice :-i"));
    assert!(has(&cmd(&mut w, carol, "WHO *"), " alice "));
    assert!(has(
        &cmd(&mut w, carol, "LUSERS"),
        ":There are 3 users and 0 invisible on 3 servers"
    ));
    let first = w.snapshot("a").expect("alive").state_hash;
    for n in NODES {
        assert_eq!(w.snapshot(n).expect("alive").state_hash, first, "{n}");
    }
}

#[test]
fn commands_pipelined_behind_registration_run_registered() {
    // The world's first two connections (alice on a, bob on b) resolve, with ident, 300 ms after asking.
    let mut lookup = SimLookup {
        delay_ms: 300,
        ..SimLookup::default()
    };
    for (conn, name) in [(1, "alice"), (2, "bob")] {
        let ip: IpAddr = sim_client_ip(ConnId(conn)).parse().expect("ip");
        lookup
            .dns
            .insert(ip, Some((format!("{name}.example.net"), vec![ip])));
        lookup.ident.insert(ip, Some(name.to_string()));
    }
    let mut w = world_with(
        11,
        WorldOptions {
            lookup: Some(lookup),
            input_lag: true,
            split_chunks: true,
            ..WorldOptions::default()
        },
    );
    let alice = w.client_open("a");
    let bob = w.client_open("b");
    assert_eq!((alice, bob), (ConnId(1), ConnId(2)));
    // As real clients do: registration and the first commands in one write, before any reply.
    w.client_send(bob, b"NICK bob\r\nUSER bob 0 * :Bob\r\nJOIN #c\r\n");
    w.client_send(
        alice,
        b"CAP LS 302\r\nNICK alice\r\nUSER alice 0 * :Alice\r\nCAP REQ :multi-prefix\r\nCAP END\r\n\
          JOIN #c\r\nPRIVMSG #c :hello\r\nPRIVMSG NickServ :IDENTIFY alice secret\r\n",
    );
    w.run_for_ms(100);
    // While the lookups run the commands wait (across a hot-reload handover too), unanswered.
    let early = w.client_take_lines(alice);
    assert!(!has(&early, " 001 "), "{early:?}");
    assert!(!has(&early, " 451 "), "{early:?}");
    w.handover("a").expect("handover");
    // IRCu's input lag: the registration lines use up the ten seconds, the rest run as the lag drains.
    w.run_for_ms(15_000);
    let lines = w.client_take_lines(alice);
    assert!(!has(&lines, " 451 "), "{lines:?}");
    let at = |needle: &str| {
        lines
            .iter()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no {needle}: {lines:?}"))
    };
    assert!(at(" 001 alice ") < at(":alice!alice@alice.example.net JOIN #c"));
    assert!(
        at(":alice!alice@alice.example.net JOIN #c") < at(" 401 alice NickServ "),
        "{lines:?}"
    );
    let bob_lines = w.client_take_lines(bob);
    assert!(!has(&bob_lines, " 451 "), "{bob_lines:?}");
    let joined = bob_lines
        .iter()
        .position(|l| l == ":alice!alice@alice.example.net JOIN #c");
    let said = bob_lines
        .iter()
        .position(|l| l == ":alice!alice@alice.example.net PRIVMSG #c :hello");
    assert!(
        matches!((joined, said), (Some(j), Some(s)) if j < s),
        "{bob_lines:?}"
    );
}
