//! The P10 border under the simulator (p10-border.md): a scripted ircu2 tree ([`SimP10Peer`]) linked to the
//! border of a mesh, driven from both sides (P10 lines from the peer, IRC clients on the mesh), with the
//! existing mesh checks ([`mesh_failures`]: every node alive, ready and equal, state and counter invariants) and the
//! P10 oracle ([`p10_failures`]: every node's projection equals what the P10 tree believes) after quiescence. Every
//! scenario returns its trace hash; `the_scenarios_are_deterministic` runs each twice.
//!
//! Border failover is manual (one configured border): when the border dies or is cut off the P10 side is dropped on
//! the other side and no other node links; a signed config moving the border makes the new border link once the old
//! one is known to have closed its link (the handoff fence). A border cut off from every hub closes its link within
//! its hub lease. The border is the config's gateway member: each signed config here makes the node it names a
//! gateway (no votes, linked to hubs only) and every other node a hub. Throughout, at most one node holds the P10 link
//! or may open one ([`World::p10_link_violations`], checked by [`settle`] and the random runs).

use std::collections::BTreeSet;

use ircu3_core::event::Payload;
use ircu3_core::ids::{AttachId, ServerId, SessionId};
use ircu3_core::netconfig::{self, NetConfig, NetRole};
use ircu3_core::p10::P10Config;
use ircu3_core::regcheck::{CheckHold, CheckKind, OnUnreachable, RegCheck};
use ircu3_core::rules;
use ircu3_core::sline::SlineConfig;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_node::io::{InjectOp, Input, Output, RequestId};
use ircu3_p10::base64::{ClientNumeric, ServerNumeric};
use ircu3_p10::parse::{BurstMember, BurstModes, ChanMode, ChanModeChange, MAX_OPLEVEL, Source};
use ircu3_sim::p10peer::{
    BurstFlags, CheckService, NewUser, SaslService, SimP10Peer, p10_failures,
};
use ircu3_sim::{
    BOOT_MS, SimNodeSpec, World, WorldOptions, for_each_seed, mesh_failures, network_config,
    seed_range_capped,
};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

const SECRET: [u8; 32] = [7; 32];
const MESH: &str = "mesh.p10.test";
const MESH_NUM: u16 = 9;
const HUB: &str = "hub.p10.test";
const HUB_NUM: u16 = 1;
const SERVICES: &str = "services.p10.test";
const SERVICES_NUM: u16 = 2;
const LEAF: &str = "leaf.p10.test";
const LEAF_NUM: u16 = 3;
const PASSWORD: &str = "linkpass";
/// The ccontrol-like check service (registration checks).
const CCONTROL: &str = "ccontrol.p10.test";
const CCONTROL_NUM: u16 = 4;
/// ccontrol's `url_excessive_conn`.
const LIMITS_URL: &str = " (see https://limits.p10.test)";
/// An address over its limit at ccontrol.
const OVER_LIMIT: &str = "203.0.113.9";
/// A P10 server sending `SL` lines (ignored: there is no P10 spam filter).
const SPAMFILTER: &str = "spamfilter.p10.test";
const SPAMFILTER_NUM: u16 = 5;

/// Four nodes: h1-h2-h3 a triangle, h4 hanging off h2 and h3. h1 is the border (a gateway member, linked to the hubs
/// h2 and h3) unless a test moves it; the others are hubs.
const NODES: [&str; 4] = ["h1", "h2", "h3", "h4"];
const LINKS: [(&str, &str); 5] = [
    ("h1", "h2"),
    ("h1", "h3"),
    ("h2", "h3"),
    ("h2", "h4"),
    ("h3", "h4"),
];

fn members() -> Vec<(String, ServerId)> {
    NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect()
}

fn links() -> Vec<(String, String)> {
    LINKS
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

/// Every node's config. The hub lease's settle time (`p10_lease_stable_ms`) is off: these scenarios are about who
/// may link and when the gate lets it, measured against the lease itself; `p10_lag.rs` runs with the default.
fn node_config(name: &str, id: u32, net: &ircu3_node::config::NetworkConfig) -> NodeConfig {
    let mut config = NodeConfig::with_defaults(name, ServerId(id), net.clone());
    config.admin_key = Some(netconfig::public_key(&SECRET));
    config.p10_lease_stable_ms = 0;
    // These tests check IRCu's outcome of a split: the Netsplit right after the Partition, not after the stage 2
    // timer (`lag.rs` and `soft_split.rs` cover the timer).
    config.netsplit_delay_ms = Some(0);
    config
}

/// `config` advertising `max_rules` (`None`: the default), unreleased rules versions allowed when it names one.
fn with_rules(mut config: NodeConfig, max_rules: Option<u16>) -> NodeConfig {
    if let Some(max) = max_rules {
        config.max_rules_version = max;
        config.allow_unreleased_rules = max > rules::SUPPORTED_MAX_RULES;
    }
    config
}

fn id_of(name: &str) -> u32 {
    NODES.iter().position(|n| *n == name).expect("node") as u32 + 1
}

/// The world with signed config 1 naming `border` the border (uworld: the services server).
fn world(seed: u64, border: &str) -> World {
    world_with(seed, border, WorldOptions::default())
}

/// [`world`] with `options`.
fn world_with(seed: u64, border: &str, options: WorldOptions) -> World {
    world_full(seed, border, options, |_| {})
}

/// [`world_with`] with every node's config passed through `edit`.
fn world_full(
    seed: u64,
    border: &str,
    options: WorldOptions,
    edit: impl Fn(&mut NodeConfig),
) -> World {
    let net = network_config(&members(), &links());
    let specs = members()
        .iter()
        .map(|(name, id)| {
            let mut config = node_config(name, id.0, &net);
            edit(&mut config);
            SimNodeSpec {
                name: name.clone(),
                config,
            }
        })
        .collect();
    let mut w = World::with_options(seed, specs, links(), options);
    w.run_for_ms(BOOT_MS + 4_000);
    propose(&mut w, 1, border);
    w
}

/// Signs and proposes config `version` with the P10 table naming `border`.
fn propose(w: &mut World, version: u64, border: &str) {
    propose_with(w, version, border, Vec::new());
}

/// [`propose`] with registration `checks`.
fn propose_with(w: &mut World, version: u64, border: &str, checks: Vec<RegCheck>) {
    propose_full(w, version, border, checks, None);
}

/// [`propose`] with registration `checks` and an `[sline]` table.
fn propose_full(
    w: &mut World,
    version: u64,
    border: &str,
    checks: Vec<RegCheck>,
    sline: Option<SlineConfig>,
) {
    let origin = NODES
        .iter()
        .find(|n| w.is_alive(n))
        .expect("a live node")
        .to_string();
    let request = submit_config(w, &origin, version, border, checks, sline);
    w.run_for_ms(3_000);
    assert!(
        w.outputs_for(request)
            .iter()
            .any(|o| matches!(o, Output::Created { .. })),
        "config {version}: {:?}",
        w.outputs_for(request)
    );
}

/// [`propose`] at the node `origin`, which must create the config event.
fn propose_at(w: &mut World, origin: &str, version: u64, border: &str) {
    let request = submit_config(w, origin, version, border, Vec::new(), None);
    w.run_for_ms(3_000);
    assert!(
        w.outputs_for(request)
            .iter()
            .any(|o| matches!(o, Output::Created { .. })),
        "config {version} at {origin}: {:?}",
        w.outputs_for(request)
    );
}

/// Signs config `version` with the P10 table naming `border` (the gateway member; every other member a hub) and
/// proposes it at `origin`; the request id.
fn submit_config(
    w: &mut World,
    origin: &str,
    version: u64,
    border: &str,
    checks: Vec<RegCheck>,
    sline: Option<SlineConfig>,
) -> RequestId {
    let mut c: NetConfig = w
        .node(origin)
        .expect("alive")
        .network()
        .to_net_config(version, netconfig::public_key(&SECRET));
    for m in &mut c.members {
        if m.name == border {
            m.role = NetRole::Gateway;
            m.votes = 0;
            m.address = None;
        } else if m.role == NetRole::Gateway {
            m.role = NetRole::Hub;
            m.votes = 1;
            m.address = Some(format!("{}:7000", m.name));
        }
    }
    c.p10 = Some(Box::new(P10Config {
        name: MESH.into(),
        numeric: ircu3_core::p10::ServerNumeric(MESH_NUM),
        description: "the mesh".into(),
        gateway: border.into(),
        oper_class: "oper".into(),
        uworld: vec![SERVICES.into()],
        servers: Vec::new(),
        uplinks: vec![HUB.into()],
        network_features: false,
        network_time: false,
    }));
    c.registration_checks = checks;
    c.sline = sline;
    let request = RequestId((1 << 40) + version);
    w.input(
        origin,
        Input::ProposeNetworkConfig {
            request,
            signature: c.sign(&SECRET),
            config: c,
            expect_head: None,
        },
    )
    .expect("known node");
    request
}

fn peer() -> SimP10Peer {
    SimP10Peer::new(HUB, HUB_NUM, MESH, MESH_NUM, PASSWORD)
}

fn sn(v: u16) -> ServerNumeric {
    ServerNumeric::new(v).expect("numeric")
}

/// The usual tree: the hub, a leaf behind it and a services server (`+s`, U:lined) with its bot `X`.
fn tree(w: &mut World) -> ClientNumeric {
    w.with_p10_peer(|p, now| {
        p.add_server(LEAF, LEAF_NUM, None, false, now);
        p.add_server(SERVICES, SERVICES_NUM, None, true, now);
        let mut x = NewUser::plain("X");
        x.umodes = "iodk".into();
        x.host = "channels.p10.test".into();
        x.ip = "0.0.0.0".parse().expect("ip");
        p.add_user(Some(sn(SERVICES_NUM)), &x, now)
    })
}

/// A registered IRC client `nick` on `node`.
fn client(w: &mut World, node: &str, nick: &str) -> ConnId {
    let c = w.client_open(node);
    w.client_send(
        c,
        format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\n").as_bytes(),
    );
    w.run_for_ms(200);
    let lines = w.client_take_lines(c);
    assert!(
        lines.iter().any(|l| l.contains(" 001 ")),
        "{nick} on {node}: {lines:?}"
    );
    c
}

fn send(w: &mut World, c: ConnId, line: &str) {
    w.client_send(c, format!("{line}\r\n").as_bytes());
}

/// Runs until the mesh and the P10 oracle hold (or panics with both reports after 60 s of virtual time).
#[track_caller]
fn settle(w: &mut World, seed: u64, what: &str) {
    let mut last = Vec::new();
    for _ in 0..120 {
        w.run_for_ms(500);
        w.assert_summaries_match();
        let mut f: Vec<String> = w
            .p10_link_violations()
            .iter()
            .map(|v| format!("two P10 links {v}"))
            .collect();
        if !f.is_empty() {
            last = f;
            break;
        }
        f = mesh_failures(w);
        if f.is_empty() {
            let peer = w.p10_peer().expect("peer");
            if peer.registered() {
                f = p10_failures(w, peer, w.now().wall_ms);
            } else {
                f.push(format!("P10 link not registered ({:?})", peer.phase()));
            }
        }
        if f.is_empty() {
            return;
        }
        last = f;
    }
    let peer = w.p10_peer().expect("peer");
    let tail: Vec<&String> = peer.received.iter().rev().take(40).collect();
    let notes: Vec<_> = peer.notes.iter().rev().take(20).collect();
    let mut nodes = String::new();
    for n in NODES {
        if let Some(node) = w.node(n) {
            let p = &node.state().p10;
            nodes.push_str(&format!(
                "\n  {n}: border={} owner={:?} servers={} users={} warnings={:?}",
                node.is_p10_gateway(),
                p.owner,
                p.servers.len(),
                p.users.len(),
                w.host_controls(n)
                    .iter()
                    .filter(|o| matches!(o, ircu3_irc::server::ServerOutput::Warning { .. }))
                    .collect::<Vec<_>>()
            ));
        }
    }
    panic!(
        "P10 SIM FAILURE seed={seed} case={what}\n  - {}\nnodes:{nodes}\nlinked: {:?}\nlast lines from the border (newest first): {tail:#?}\npeer notes: {notes:#?}",
        last.join("\n  - "),
        w.p10_linked_node()
    );
}

/// The mesh is settled and holds no P10 side anywhere (`except`: nodes allowed to keep it).
#[track_caller]
fn assert_no_p10_side(w: &World, nodes: &[&str]) {
    for n in nodes {
        if let Some(node) = w.node(n) {
            let s = node.state();
            assert!(s.p10.is_empty(), "{n} keeps a P10 side: {:?}", s.p10);
        }
    }
}

fn lines_after(w: &mut World, c: ConnId, line: &str, ms: u64) -> Vec<String> {
    w.client_take_lines(c);
    send(w, c, line);
    w.run_for_ms(ms);
    w.client_take_lines(c)
}

fn op(n: ClientNumeric, add: bool) -> ChanModeChange {
    ChanModeChange {
        add,
        mode: ChanMode::Op(n, None),
    }
}

fn flag(f: char, add: bool) -> ChanModeChange {
    ChanModeChange {
        add,
        mode: ChanMode::Flag(f),
    }
}

fn opped(n: ClientNumeric) -> BurstMember {
    BurstMember {
        numeric: n,
        op: Some(MAX_OPLEVEL),
        voice: false,
    }
}

fn modes(flags: &str, key: Option<&str>) -> BurstModes {
    BurstModes {
        flags: flags.into(),
        key: key.map(str::to_string),
        ..BurstModes::default()
    }
}

/// The mesh channel `name` on `node`.
fn chan<'a>(w: &'a World, node: &str, name: &str) -> Option<&'a ircu3_core::state::Channel> {
    w.node(node)?
        .state()
        .channels
        .get(&rules::casefold_rfc1459(name))
}

fn now_s(w: &World) -> u64 {
    w.now().wall_ms / 1000
}

// ---- scenarios ----

/// The oracle is not vacuous: a tree that lost a user, or a member's op, is reported.
fn oracle_self_check(w: &World) {
    let mut peer = w.p10_peer().expect("peer").clone();
    let now = w.now().wall_ms;
    assert!(p10_failures(w, &peer, now).is_empty());
    if let Some(n) = peer.mirror.users.keys().next().copied() {
        peer.mirror.remove_user(n);
        assert!(
            !p10_failures(w, &peer, now).is_empty(),
            "a lost user is noticed"
        );
    }
    let mut peer = w.p10_peer().expect("peer").clone();
    if let Some(c) = peer.mirror.channels.values_mut().next() {
        if let Some(m) = c.members.values_mut().next() {
            m.op = if m.op.is_some() {
                None
            } else {
                Some(MAX_OPLEVEL)
            };
        }
        assert!(
            !p10_failures(w, &peer, now).is_empty(),
            "a changed op is noticed"
        );
    }
}

/// Burst both ways: the P10 tree (hub, a leaf, services with X; users on each; channels with a topic, a ban and a
/// G-line) links to a mesh with users and channels on several nodes. Afterwards every node sees the P10 side and the
/// tree sees every mesh user and channel, EB and EA crossed both ways.
fn burst_both_ways(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    let alice = client(&mut w, "h4", "alice");
    let bob = client(&mut w, "h2", "bob");
    let _long = client(&mut w, "h3", "averyverylongnick");
    send(&mut w, alice, "JOIN #mesh");
    w.run_for_ms(200);
    send(&mut w, bob, "JOIN #mesh");
    send(&mut w, alice, "TOPIC #mesh :mesh topic");
    send(&mut w, alice, "MODE #mesh +mlb 20 *!*@ban.example");
    send(&mut w, bob, "AWAY :lunch");
    w.run_for_ms(500);
    w.attach_p10_peer(peer());
    tree(&mut w);
    w.with_p10_peer(|p, now| {
        let carol = p.add_user(None, &NewUser::plain("carol"), now);
        let dan = p.add_user(Some(sn(LEAF_NUM)), &NewUser::plain("dan"), now);
        p.join(carol, "#p10", now);
        p.join(dan, "#p10", now);
        p.topic(Source::User(carol), "#p10", "p10 topic", now);
        p.mode(
            Source::User(carol),
            "#p10",
            vec![ChanModeChange {
                add: true,
                mode: ChanMode::Ban("*!*@bad.example".into()),
            }],
            now,
        );
        p.away(dan, Some("gone"), now);
        p.gline(
            Source::Server(sn(HUB_NUM)),
            "*@spam.example",
            true,
            3_600,
            now,
            "spam",
            now,
        );
    });
    settle(&mut w, seed, "burst_both_ways");
    oracle_self_check(&w);
    let lines = lines_after(&mut w, bob, "WHOIS dan", 300);
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" 312 bob dan leaf.p10.test ")),
        "{lines:?}"
    );
    let peer = w.p10_peer().expect("peer");
    assert!(peer.got_eob && peer.got_eob_ack, "EB/EA both ways");
    assert!(peer.user("alice").is_some() && peer.user("bob").is_some());
    assert!(
        peer.user("averyverylongnick").is_none(),
        "a nick over NICKLEN is not introduced"
    );
    for n in NODES {
        let s = w.node(n).expect("alive").state();
        assert!(
            s.glines
                .values()
                .any(|g| g.host.as_deref() == Some("spam.example")),
            "{n}"
        );
    }
    w.trace_hash()
}

/// TS wars at link time, both directions: a channel each side holds, the mesh older, equal or newer than the tree.
/// The older side's modes and ops win and the newer side's are wiped; equal timestamps merge.
fn ts_wars_at_link(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    let alice = client(&mut w, "h2", "alice");
    for c in ["#older", "#equal", "#newer"] {
        send(&mut w, alice, &format!("JOIN {c}"));
        send(&mut w, alice, &format!("MODE {c} +m"));
    }
    w.run_for_ms(500);
    let mesh_ts = chan(&w, "h1", "#equal").expect("#equal").created.wall_ms / 1000;
    w.attach_p10_peer(peer());
    tree(&mut w);
    w.with_p10_peer(|p, now| {
        let carol = p.add_user(None, &NewUser::plain("carol"), now);
        p.create(carol, "#older", mesh_ts + 50, now);
        p.create(carol, "#equal", mesh_ts, now);
        p.create(carol, "#newer", mesh_ts - 50, now);
        for c in ["#older", "#equal", "#newer"] {
            p.mode(Source::User(carol), c, vec![flag('n', true)], now);
        }
    });
    settle(&mut w, seed, "ts_wars_at_link");
    let op_of = |w: &World, c: &str, nick: &str| {
        let s = w.node("h3").expect("alive").state();
        let sid = s.nicks[&rules::casefold_rfc1459(nick)];
        s.channels[&rules::casefold_rfc1459(c)].members[&sid].op
    };
    let older = chan(&w, "h4", "#older").expect("#older");
    assert_eq!(older.created.wall_ms / 1000, mesh_ts);
    assert!(older.modes.moderated && !older.modes.no_external);
    assert!(op_of(&w, "#older", "alice") && !op_of(&w, "#older", "carol"));
    let equal = chan(&w, "h4", "#equal").expect("#equal");
    assert!(equal.modes.moderated && equal.modes.no_external);
    assert!(op_of(&w, "#equal", "alice") && op_of(&w, "#equal", "carol"));
    let newer = chan(&w, "h4", "#newer").expect("#newer");
    assert_eq!(newer.created.wall_ms / 1000, mesh_ts - 50);
    assert!(!newer.modes.moderated && newer.modes.no_external);
    assert!(!op_of(&w, "#newer", "alice") && op_of(&w, "#newer", "carol"));
    w.trace_hash()
}

/// TS wars in the steady state, P10 to mesh: GNUWorld-style `BURST`s outside the net burst with an older, equal or
/// newer timestamp than the mesh's channels.
fn ts_wars_steady(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    let x = tree(&mut w);
    let alice = client(&mut w, "h3", "alice");
    for c in ["#older", "#equal", "#newer"] {
        send(&mut w, alice, &format!("JOIN {c}"));
        send(&mut w, alice, &format!("MODE {c} +t"));
    }
    settle(&mut w, seed, "ts_wars_steady: before");
    let mesh_ts = chan(&w, "h1", "#equal").expect("#equal").created.wall_ms / 1000;
    let svc = sn(SERVICES_NUM);
    w.with_p10_peer(|p, now| {
        for (c, ts) in [
            ("#older", mesh_ts - 30),
            ("#equal", mesh_ts),
            ("#newer", mesh_ts + 30),
        ] {
            p.burst_channel(svc, c, ts, modes("nR", None), vec![opped(x)], vec![], now);
        }
    });
    settle(&mut w, seed, "ts_wars_steady");
    let s = w.node("h2").expect("alive").state();
    let alice_sid = s.nicks["alice"];
    let x_sid = s.nicks["x"];
    let c = |n: &str| &s.channels[n];
    assert_eq!(c("#older").created.wall_ms / 1000, mesh_ts - 30);
    assert!(!c("#older").members[&alice_sid].op && c("#older").members[&x_sid].op);
    assert!(!c("#older").modes.topic_ops && c("#older").modes.registered);
    assert!(c("#equal").members[&alice_sid].op && c("#equal").members[&x_sid].op);
    assert!(c("#equal").modes.topic_ops && c("#equal").modes.registered);
    assert!(c("#newer").members[&alice_sid].op && !c("#newer").members[&x_sid].op);
    assert!(c("#newer").modes.topic_ops && !c("#newer").modes.registered);
    w.trace_hash()
}

/// Net Rider, both directions: an older mesh channel with a key bursts into the tree, whose member without the key
/// is kicked by its own server; an older P10 `BURST` with `+i` kicks the mesh's members.
fn net_rider(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    let alice = client(&mut w, "h2", "alice");
    let bob = client(&mut w, "h4", "bob");
    send(&mut w, alice, "JOIN #keyed");
    send(&mut w, alice, "MODE #keyed +k sekrit");
    send(&mut w, alice, "JOIN #open");
    w.run_for_ms(200);
    send(&mut w, bob, "JOIN #open");
    w.run_for_ms(500);
    let mesh_ts = chan(&w, "h1", "#keyed").expect("#keyed").created.wall_ms / 1000;
    w.attach_p10_peer(peer());
    let x = tree(&mut w);
    w.with_p10_peer(|p, now| {
        let carol = p.add_user(None, &NewUser::plain("carol"), now);
        p.create(carol, "#keyed", mesh_ts + 60, now);
    });
    settle(&mut w, seed, "net_rider: mesh to P10");
    let peer = w.p10_peer().expect("peer");
    assert!(
        peer.sent
            .iter()
            .any(|l| l.contains(" K #keyed ") && l.ends_with(":Net Rider")),
        "carol kicked as a net rider: {:?}",
        peer.sent
    );
    assert_eq!(chan(&w, "h3", "#keyed").expect("#keyed").members.len(), 1);
    let open_ts = chan(&w, "h1", "#open").expect("#open").created.wall_ms / 1000;
    let svc = sn(SERVICES_NUM);
    w.client_take_lines(bob);
    w.with_p10_peer(|p, now| {
        p.burst_channel(
            svc,
            "#open",
            open_ts - 10,
            modes("i", None),
            vec![opped(x)],
            vec![],
            now,
        );
    });
    settle(&mut w, seed, "net_rider: P10 to mesh");
    let open = chan(&w, "h2", "#open").expect("#open");
    assert_eq!(open.members.len(), 1, "alice and bob kicked: {open:?}");
    let lines = w.client_take_lines(bob);
    assert!(
        lines.iter().any(|l| l.contains("KICK #open bob")),
        "{lines:?}"
    );
    w.trace_hash()
}

/// Runs in 1 ms steps until the gateway (h1) holds `nick`: it sends the user's `N` to the tree at once, so a P10
/// user introduced now crosses it on the link.
fn wait_for_gateway_nick(w: &mut World, nick: &str) {
    let folded = rules::casefold_rfc1459(nick);
    for _ in 0..1_000 {
        if w.node("h1")
            .is_some_and(|n| n.state().nicks.contains_key(&folded))
        {
            return;
        }
        w.run_for_ms(1);
    }
    panic!("the gateway never saw {nick}");
}

/// Whether the holder of `nick` is a P10 user (`None`: nobody holds it).
fn survivor(w: &World, nick: &str) -> Option<bool> {
    let s = w.node("h1")?.state();
    let sid = s.nicks.get(&rules::casefold_rfc1459(nick))?;
    Some(s.p10.user(*sid).is_some())
}

/// Nick collisions crossing on the link (IRCu's rule): a mesh client and a P10 user take the same nick at
/// the same instant. Different user@IP: the younger dies; same user@IP: the older dies; equal TS: both die. Then a
/// P10 nick change crossing a mesh nick change onto the same nick.
fn nick_collisions(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    settle(&mut w, seed, "nick_collisions: linked");
    // (nick, P10 ts offset from now, same user@IP, the P10 user survives (None: both die))
    let cases: [(&str, i64, bool, Option<bool>); 5] = [
        ("older", -10, false, Some(true)),
        ("younger", 10, false, Some(false)),
        ("equal", 0, false, None),
        ("sameold", -10, true, Some(false)),
        ("sameyoung", 10, true, Some(true)),
    ];
    let mut conns = Vec::new();
    for (nick, off, same, _) in cases {
        let c = w.client_open("h2");
        let ip = ircu3_sim::sim_client_ip(c);
        let now = now_s(&w);
        w.client_send(
            c,
            format!("NICK {nick}\r\nUSER {nick} 0 * :Real\r\n").as_bytes(),
        );
        // The client is a hub's: the introductions cross on the link once the gateway holds it.
        wait_for_gateway_nick(&mut w, nick);
        w.with_p10_peer(|p, _| {
            let mut u = NewUser::plain(nick);
            u.ts = Some(now.saturating_add_signed(off));
            if same {
                u.ident = nick.to_string();
                u.ip = ip.parse().expect("ip");
            }
            p.add_user(None, &u, now);
        });
        conns.push(c);
    }
    settle(&mut w, seed, "nick_collisions");
    for ((nick, _, _, expect), c) in cases.iter().zip(&conns) {
        assert_eq!(survivor(&w, nick), *expect, "{nick}");
        let mesh_alive = w.client_closed(*c).is_none();
        assert_eq!(
            mesh_alive,
            *expect == Some(false),
            "{nick}: mesh client alive"
        );
    }
    let zed = client(&mut w, "h2", "zmesh");
    let zp = w.with_p10_peer(|p, now| p.add_user(None, &NewUser::plain("zp10"), now));
    settle(&mut w, seed, "nick_collisions: before the change");
    send(&mut w, zed, "NICK zed");
    w.with_p10_peer(|p, now| p.nick_change(zp, "zed", now));
    settle(&mut w, seed, "nick_collisions: nick changes");
    w.trace_hash()
}

/// Two mesh clients take the same nick on two hubs before either hub hears of the other (h2's link lags): the log
/// orders the introductions and the newer one, already introduced to the tree, is killed as an ircu2 server kills
/// the newer of two different users (`m_nick.c` 446-497). The tree gets the gateway's `KILL` with IRCu's reason, the
/// loser's client `436` and `Closing Link`, and the older keeps the nick on both sides.
fn mesh_nick_collision_reaches_the_tree(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    settle(&mut w, seed, "mesh_nick_collision_reaches_the_tree: linked");
    w.set_delay("h2", 2_500);
    let older = w.client_open("h2");
    w.client_send(older, b"NICK kim\r\nUSER kim 0 * :Real kim\r\n");
    w.run_for_ms(1_200);
    let newer = client(&mut w, "h3", "kim");
    let introduced = |w: &World| {
        w.p10_peer()
            .is_some_and(|p| p.received.iter().any(|l| l.contains(" N kim ")))
    };
    for _ in 0..1_000 {
        if introduced(&w) {
            break;
        }
        w.run_for_ms(1);
    }
    assert!(introduced(&w), "the tree saw h3's kim first");
    let mark = w.p10_peer().expect("peer").received.len();
    w.run_for_ms(2_000);
    w.set_delay("h2", 0);
    settle(&mut w, seed, "mesh_nick_collision_reaches_the_tree");
    let lines = received_since(&w, mark);
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" D ") && l.ends_with(" (overruled by older nick)")),
        "{lines:?}"
    );
    assert!(w.client_closed(older).is_none(), "the older kim stays");
    assert!(w.client_closed(newer).is_some(), "the newer kim is killed");
    assert_eq!(survivor(&w, "kim"), Some(false));
    w.trace_hash()
}

/// A topic the tree already has from a mesh user that a late nick collision then removes from before it: h2's kim
/// sets a topic, the tree gets it, and h3's older kim (its link lagging) arrives after. The log places h3's
/// introduction first, so h2's kim never held the nick and its topic is void: the mesh is back on the earlier topic.
/// The tree takes that topic only with a time no older than its own (`m_topic.c` 207-208), and the mesh records that
/// time, so both sides end with the same topic.
fn voided_topic_restored_on_the_tree(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let owner = client(&mut w, "h2", "owner");
    send(&mut w, owner, "JOIN #void");
    w.run_for_ms(200);
    send(&mut w, owner, "TOPIC #void :first");
    settle(&mut w, seed, "voided_topic_restored_on_the_tree: linked");
    w.set_delay("h3", 3_000);
    let older = w.client_open("h3");
    w.client_send(older, b"NICK kim\r\nUSER kim 0 * :Real kim\r\n");
    w.run_for_ms(1_200);
    let newer = client(&mut w, "h2", "kim");
    send(&mut w, newer, "JOIN #void");
    w.run_for_ms(200);
    send(&mut w, newer, "TOPIC #void :second");
    w.run_for_ms(1_000);
    let seen = |w: &World, text: &str| {
        w.p10_peer()
            .expect("peer")
            .mirror
            .channel("#void")
            .and_then(|c| c.topic.clone())
            .is_some_and(|t| t.text == text)
    };
    assert!(seen(&w, "second"), "the tree took kim's topic");
    w.set_delay("h3", 0);
    settle(&mut w, seed, "voided_topic_restored_on_the_tree");
    assert!(seen(&w, "first"), "the tree is back on the earlier topic");
    let state = w.node("h1").expect("alive").state();
    assert_eq!(
        state.channels["#void"]
            .topic
            .as_ref()
            .map(|t| t.text.as_str()),
        Some("first")
    );
    assert!(
        w.client_closed(newer).is_some(),
        "h2's kim lost the collision"
    );
    w.trace_hash()
}

/// A mesh split in which both sides take the same nick: the far side first, then the gateway's side, whose user the
/// tree sees. At the heal the merge kills the newer one (`m_nick.c` 446-497): the tree gets the gateway's `KILL`
/// with IRCu's reason, then the far side's user.
fn heal_nick_collision_reaches_the_tree(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    settle(&mut w, seed, "heal_nick_collision_reaches_the_tree: linked");
    w.partition(&[
        vec!["h1".into(), "h2".into()],
        vec!["h3".into(), "h4".into()],
    ]);
    w.run_for_ms(8_000);
    let far = client(&mut w, "h3", "lee");
    w.run_for_ms(1_200);
    let near = client(&mut w, "h2", "lee");
    w.run_for_ms(1_000);
    assert!(
        w.p10_peer().expect("peer").user("lee").is_some(),
        "the tree sees the gateway side's lee"
    );
    let mark = w.p10_peer().expect("peer").received.len();
    w.heal();
    settle(&mut w, seed, "heal_nick_collision_reaches_the_tree");
    let lines = received_since(&w, mark);
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" D ") && l.ends_with(" (overruled by older nick)")),
        "{lines:?}"
    );
    assert!(w.client_closed(far).is_none(), "the older lee stays");
    assert!(w.client_closed(near).is_some(), "the newer lee is killed");
    assert_eq!(survivor(&w, "lee"), Some(false));
    w.trace_hash()
}

/// A P10 user that lost a nick collision at the gateway, while the mesh user that beat it had already quit on its
/// hub: the hub's `QUIT` reaches the gateway late, with an earlier stamp than the P10 user's batch, and re-applying
/// that batch after it leaves the P10 user its nick in the mesh. The gateway had killed it toward the tree (IRCu's
/// rule: the older nick wins), so the mesh must not keep it: nobody holds the nick at the end, on either side.
fn collision_undone_by_a_late_quit(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    settle(&mut w, seed, "collision_undone_by_a_late_quit: linked");
    // Everything the hub sends takes half a second: the gateway learns of the client after it has quit.
    w.set_delay("h2", 500);
    let c = w.client_open("h2");
    w.client_send(c, b"NICK fay\r\nUSER fay 0 * :Real\r\n");
    w.run_for_ms(100);
    send(&mut w, c, "QUIT :bye");
    wait_for_gateway_nick(&mut w, "fay");
    // The tree introduces a younger fay while the mesh's crosses the link: the tree's loses, on both sides.
    w.with_p10_peer(|p, now| {
        let mut u = NewUser::plain("fay");
        u.ts = Some(now + 10);
        p.add_user(None, &u, now);
    });
    w.run_for_ms(1_000);
    w.set_delay("h2", 0);
    settle(&mut w, seed, "collision_undone_by_a_late_quit");
    assert_eq!(survivor(&w, "fay"), None);
    // The other order: the mesh user's introduction, stamped before the P10 user's batch, reaches the gateway after
    // the batch applied; placed before it, the P10 user loses the collision and the gateway's diff kills it toward
    // the tree. The user's `QUIT`, stamped before the batch too, comes later still.
    w.set_delay("h2", 500);
    let c = w.client_open("h2");
    w.client_send(c, b"NICK gil\r\nUSER gil 0 * :Real\r\n");
    for _ in 0..1_000 {
        if w.node("h2")
            .is_some_and(|n| n.state().nicks.contains_key("gil"))
        {
            break;
        }
        w.run_for_ms(1);
    }
    w.run_for_ms(100);
    send(&mut w, c, "QUIT :bye");
    w.run_for_ms(350);
    w.with_p10_peer(|p, now| {
        let mut u = NewUser::plain("gil");
        u.ts = Some(now + 10);
        p.add_user(None, &u, now);
    });
    w.run_for_ms(1_000);
    w.set_delay("h2", 0);
    settle(
        &mut w,
        seed,
        "collision_undone_by_a_late_quit: late introduction",
    );
    assert_eq!(survivor(&w, "gil"), None);
    w.trace_hash()
}

/// A mesh split and a 3-way heal with P10 members: the far side drops the P10 side and its users quit on
/// the tree; both sides change a shared channel; at the heal the tree converges on the mesh's merge.
fn split_and_heal(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let alice = client(&mut w, "h2", "alice");
    let dave = client(&mut w, "h3", "dave");
    send(&mut w, alice, "JOIN #heal");
    w.run_for_ms(200);
    send(&mut w, dave, "JOIN #heal");
    w.run_for_ms(200);
    send(&mut w, alice, "MODE #heal +o dave");
    let carol = w.with_p10_peer(|p, now| {
        let carol = p.add_user(None, &NewUser::plain("carol"), now);
        p.join(carol, "#heal", now);
        carol
    });
    settle(&mut w, seed, "split_and_heal: before");
    w.partition(&[
        vec!["h1".into(), "h2".into()],
        vec!["h3".into(), "h4".into()],
    ]);
    w.run_for_ms(8_000);
    assert_no_p10_side(&w, &["h3", "h4"]);
    assert!(!w.node("h1").expect("alive").state().p10.is_empty());
    assert!(
        w.p10_peer().expect("peer").user("dave").is_none(),
        "the far side's users quit on the tree"
    );
    send(&mut w, dave, "MODE #heal +m");
    send(&mut w, dave, "TOPIC #heal :from the far side");
    send(&mut w, alice, "MODE #heal +k key");
    let svc = sn(SERVICES_NUM);
    w.with_p10_peer(|p, now| {
        p.opmode(Source::Server(svc), "#heal", vec![op(carol, true)], now);
        p.mode(Source::User(carol), "#heal", vec![flag('s', true)], now);
    });
    w.run_for_ms(2_000);
    w.heal();
    settle(&mut w, seed, "split_and_heal");
    let peer = w.p10_peer().expect("peer");
    assert_eq!(peer.links, 1, "the link stayed up");
    let c = peer.mirror.channel("#heal").expect("#heal on the tree");
    assert!(
        c.modes.flags.contains(&'m') && c.modes.key.is_some(),
        "{c:?}"
    );
    w.trace_hash()
}

/// The border crashes: every other node drops the P10 side, no other node links, the tree loses the mesh; the
/// restarted border relinks and both sides burst again. Then a restart, a cut link, a SQUIT of the mesh by the hub
/// (each relinks) and a hot reload (keeps the link).
fn border_restart_and_crash(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let bob = client(&mut w, "h2", "bob");
    send(&mut w, bob, "JOIN #c");
    w.with_p10_peer(|p, now| {
        let carol = p.add_user(None, &NewUser::plain("carol"), now);
        p.join(carol, "#c", now);
    });
    settle(&mut w, seed, "border_restart_and_crash: linked");
    let net = w.node("h1").expect("alive").network().clone();
    w.kill("h1");
    w.run_for_ms(10_000);
    assert_eq!(w.p10_linked_node(), None, "no other node links");
    assert_no_p10_side(&w, &["h2", "h3", "h4"]);
    let peer = w.p10_peer().expect("peer");
    assert!(peer.user("bob").is_none(), "the tree lost the mesh");
    assert!(peer.user("carol").is_some());
    let lines = lines_after(&mut w, bob, "WHOIS carol", 300);
    assert!(
        lines.iter().any(|l| l.contains(" 401 bob carol ")),
        "{lines:?}"
    );
    w.restart("h1", node_config("h1", 1, &net));
    settle(&mut w, seed, "border_restart_and_crash: after the crash");
    assert_eq!(w.p10_peer().expect("peer").links, 2);
    w.restart("h1", node_config("h1", 1, &net));
    settle(&mut w, seed, "border_restart_and_crash: after a restart");
    assert_eq!(w.p10_peer().expect("peer").links, 3);
    w.p10_set_enabled(false);
    w.run_for_ms(2_000);
    assert_no_p10_side(&w, &NODES);
    w.p10_set_enabled(true);
    settle(&mut w, seed, "border_restart_and_crash: after a cut");
    w.with_p10_peer(|p, _| p.squit_mesh("bye"));
    w.run_for_ms(500);
    assert_no_p10_side(&w, &NODES);
    settle(&mut w, seed, "border_restart_and_crash: after a SQUIT");
    assert_eq!(w.p10_peer().expect("peer").links, 5);
    w.handover("h1").expect("handover");
    w.with_p10_peer(|p, now| {
        let erin = p.add_user(None, &NewUser::plain("erin"), now);
        p.join(erin, "#c", now);
    });
    settle(&mut w, seed, "border_restart_and_crash: after a hot reload");
    assert_eq!(w.p10_peer().expect("peer").links, 5);
    w.trace_hash()
}

/// Runs in steps of 50 ms for `ms`, calling `f` after each with the virtual time in ms.
fn step_for(w: &mut World, ms: u64, mut f: impl FnMut(&World, u64)) {
    let end = w.now().mono_ns / 1_000_000 + ms;
    while w.now().mono_ns / 1_000_000 < end {
        w.run_for_ms(50);
        f(w, w.now().mono_ns / 1_000_000);
    }
}

/// A hub split cuts the border off from every hub. Its hub lease lapses, so it closes its P10 link and squits our
/// numeric on its own side, before the far side's `Partition` drops the P10 side there (a deviation from IRCu, where a
/// leaf cut off from its hub keeps whatever it links); no other node links, as the config still names h1. At the heal
/// it links again and both sides burst.
fn isolated_border(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let bob = client(&mut w, "h3", "bob");
    w.with_p10_peer(|p, now| {
        p.add_user(None, &NewUser::plain("carol"), now);
    });
    settle(&mut w, seed, "isolated_border: linked");
    w.partition(&[
        vec!["h1".into()],
        vec!["h2".into(), "h3".into(), "h4".into()],
    ]);
    let cut = w.now().mono_ns / 1_000_000;
    let (mut closed, mut own, mut far) = (None, None, None);
    step_for(&mut w, 10_000, |w, ms| {
        if closed.is_none() && w.p10_linked_node().is_none() {
            closed = Some(ms);
        }
        let empty = |n: &str| w.node(n).is_some_and(|n| n.state().p10.is_empty());
        if own.is_none() && empty("h1") {
            own = Some(ms);
        }
        if far.is_none() && empty("h2") {
            far = Some(ms);
        }
    });
    let (closed, own, far) = (
        closed.expect("the link closed"),
        own.expect("the border squit its own side"),
        far.expect("the far side dropped the P10 side"),
    );
    let lease = w.node("h1").expect("alive").config().hydra_lease_ms;
    assert!(closed <= cut + lease, "closed at {closed}, cut at {cut}");
    assert!(own <= closed + 100, "squit at {own}, closed at {closed}");
    assert!(
        closed < far,
        "closed at {closed}, far side dropped at {far}"
    );
    assert_eq!(w.p10_linked_node(), None, "no other node links");
    assert_no_p10_side(&w, &NODES);
    let peer = w.p10_peer().expect("peer");
    assert!(peer.user("bob").is_none(), "the tree lost the mesh");
    let lines = lines_after(&mut w, bob, "WHOIS carol", 300);
    assert!(
        lines.iter().any(|l| l.contains(" 401 bob carol ")),
        "{lines:?}"
    );
    w.heal();
    settle(&mut w, seed, "isolated_border: healed");
    assert_eq!(w.p10_linked_node(), Some("h1"));
    assert_eq!(w.p10_peer().expect("peer").links, 2);
    let lines = lines_after(&mut w, bob, "WHOIS carol", 300);
    assert!(
        lines.iter().any(|l| l.contains(" 311 bob carol ")),
        "{lines:?}"
    );
    w.trace_hash()
}

/// A planned move to a gateway on the other side of a hub split: h3's side signs it, h1 keeps its link on its side
/// (it still has a hub there, and has not seen the config), and h3 waits for the heal: only once h1 applied the
/// `Merge` and closed its link does h3 link.
fn move_during_hub_split(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    settle(&mut w, seed, "move_during_hub_split: linked");
    w.partition(&[
        vec!["h1".into(), "h2".into()],
        vec!["h3".into(), "h4".into()],
    ]);
    w.run_for_ms(8_000);
    assert_eq!(w.p10_linked_node(), Some("h1"));
    propose_at(&mut w, "h3", 2, "h3");
    let h3 = w.node("h3").expect("alive");
    assert!(h3.is_p10_gateway());
    assert_eq!(
        h3.p10_link_gate(w.now()),
        ircu3_node::node::P10LinkGate::Handoff
    );
    w.run_for_ms(5_000);
    assert_eq!(w.p10_linked_node(), Some("h1"), "h1 keeps its side's link");
    w.heal();
    settle(&mut w, seed, "move_during_hub_split: healed");
    assert_eq!(w.p10_linked_node(), Some("h3"));
    assert_eq!(w.p10_peer().expect("peer").links, 2);
    w.trace_hash()
}

/// A planned move away from a crashed gateway: the config is signed right after h1 dies, so h2 is fenced on it, and
/// links once the hubs partition h1 off and each of them has applied the move (h1 cut off from every other hub,
/// none of which can confirm it under the old config). That evidence is lasting, so h2 lifts the fence
/// (`P10HandoffDone`). The restarted h1 does not link.
fn move_from_crashed_border(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    settle(&mut w, seed, "move_from_crashed_border: linked");
    let net = w.node("h1").expect("alive").network().clone();
    w.kill("h1");
    propose_at(&mut w, "h3", 2, "h2");
    let fenced: Vec<ServerId> = w
        .node("h2")
        .expect("alive")
        .state()
        .p10
        .previous_gateways
        .keys()
        .copied()
        .collect();
    assert_eq!(fenced, [ServerId(1)]);
    w.run_for_ms(15_000);
    assert!(
        w.p10_link_violations().is_empty(),
        "{:?}",
        w.p10_link_violations()
    );
    assert_eq!(w.p10_linked_node(), Some("h2"));
    assert!(w.p10_peer().expect("peer").registered());
    assert_no_fences(&w, &["h2", "h3", "h4"]);
    w.restart("h1", node_config("h1", 1, &net));
    settle(&mut w, seed, "move_from_crashed_border: h1 back");
    assert_eq!(w.p10_linked_node(), Some("h2"));
    w.trace_hash()
}

/// A move away from a gateway the hubs have already partitioned off, signed while one of those hubs (h3) is leaving
/// the side without the config: h2's side still lists every other hub, but h3 never applies the move, rejoins h1
/// under the old config and confirms h1's lease again. h2 stays fenced on h1 until every other hub has shown it
/// applied the move, so it does not link while h1 may; after the heal h2 holds the link.
fn move_while_a_hub_leaves_without_it(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    settle(&mut w, seed, "move_while_a_hub_leaves_without_it: linked");
    w.partition(&[vec!["h1".into()]]);
    w.run_for_ms(10_000);
    let rest: std::collections::BTreeSet<ServerId> = [2, 3, 4].into_iter().map(ServerId).collect();
    assert_eq!(
        w.node("h2").expect("alive").state().side.as_ref(),
        Some(&rest)
    );
    w.partition(&[vec!["h1".into(), "h3".into()]]);
    let request = submit_config(&mut w, "h2", 2, "h2", Vec::new(), None);
    w.run_for_ms(15_000);
    assert!(
        w.outputs_for(request)
            .iter()
            .any(|o| matches!(o, Output::Created { .. })),
        "{:?}",
        w.outputs_for(request)
    );
    assert!(w.node("h2").expect("alive").is_p10_gateway());
    assert!(
        w.node("h1").expect("alive").is_p10_gateway(),
        "h1 never saw the move"
    );
    assert!(
        w.p10_link_violations().is_empty(),
        "{:?}",
        w.p10_link_violations()
    );
    w.heal();
    settle(&mut w, seed, "move_while_a_hub_leaves_without_it: healed");
    assert_eq!(w.p10_linked_node(), Some("h2"));
    w.trace_hash()
}

/// No node of `nodes` holds a handoff fence.
fn assert_no_fences(w: &World, nodes: &[&str]) {
    for n in nodes {
        let fences = &w.node(n).expect("alive").state().p10.previous_gateways;
        assert!(fences.is_empty(), "{n}: {fences:?}");
    }
}

/// A planned move from h1 to h3 on the whole network: once every hub reports the move, h3 lifts the fence on h1
/// (`P10HandoffDone`) and no node holds it. A later hub split that puts h1 and the hub h2 on the far side then leaves
/// h3's link alone (its side keeps the hub h4): with the fence kept, h3's side would no longer hold every other hub,
/// and h3 would close its link until the heal.
fn lifted_fence_survives_a_split(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    settle(&mut w, seed, "lifted_fence_survives_a_split: linked");
    propose(&mut w, 2, "h3");
    settle(&mut w, seed, "lifted_fence_survives_a_split: moved to h3");
    assert_eq!(w.p10_linked_node(), Some("h3"));
    w.run_for_ms(3_000);
    assert_no_fences(&w, &NODES);
    let links = w.p10_peer().expect("peer").links;
    w.partition(&[
        vec!["h1".into(), "h2".into()],
        vec!["h3".into(), "h4".into()],
    ]);
    for _ in 0..30 {
        w.run_for_ms(500);
        assert_eq!(w.p10_linked_node(), Some("h3"));
    }
    let side: std::collections::BTreeSet<ServerId> = [3, 4].into_iter().map(ServerId).collect();
    assert_eq!(
        w.node("h3").expect("alive").state().side.as_ref(),
        Some(&side)
    );
    assert!(
        w.p10_link_violations().is_empty(),
        "{:?}",
        w.p10_link_violations()
    );
    assert_eq!(w.p10_peer().expect("peer").links, links, "never relinked");
    w.heal();
    settle(&mut w, seed, "lifted_fence_survives_a_split: healed");
    assert_eq!(w.p10_linked_node(), Some("h3"));
    assert_eq!(w.p10_peer().expect("peer").links, links, "never relinked");
    w.trace_hash()
}

/// Manual failover: a signed config moving a live border moves the link; the border dies and nobody takes
/// over; a config moving the border to a live node makes that node link.
fn config_moves_border(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let bob = client(&mut w, "h4", "bob");
    send(&mut w, bob, "JOIN #c");
    w.with_p10_peer(|p, now| {
        let carol = p.add_user(None, &NewUser::plain("carol"), now);
        p.join(carol, "#c", now);
    });
    settle(&mut w, seed, "config_moves_border: linked");
    propose(&mut w, 2, "h3");
    settle(&mut w, seed, "config_moves_border: moved to h3");
    assert_eq!(w.p10_linked_node(), Some("h3"));
    assert_eq!(w.p10_peer().expect("peer").links, 2);
    let net = w.node("h3").expect("alive").network().clone();
    w.kill("h3");
    w.run_for_ms(10_000);
    assert_eq!(w.p10_linked_node(), None);
    assert_no_p10_side(&w, &["h1", "h2", "h4"]);
    propose(&mut w, 3, "h2");
    w.run_for_ms(2_000);
    assert_eq!(w.p10_linked_node(), Some("h2"));
    w.restart("h3", node_config("h3", id_of("h3"), &net));
    settle(&mut w, seed, "config_moves_border: moved to h2");
    assert_eq!(w.p10_linked_node(), Some("h2"));
    w.trace_hash()
}

/// A mesh heal lowers a channel's TS below the tree's: the far side's instance is older and wins. The split stays
/// soft (the `Netsplit` is held), so the far side's servers never left the tree and come back with no netjoin burst
/// of their own. The border sends the older TS with a `MODE` (`ircd/channel.c:3516-3526`), never a `BURST` with it,
/// which would wipe the tree's modes and status (`ircd/m_burst.c:281-360`) outside a net junction; the changes the
/// heal made go explicitly, and the tree agrees with the mesh.
fn heal_lowers_the_tree_ts_with_a_mode(seed: u64) -> [u8; 32] {
    let mut w = world_full(seed, "h1", WorldOptions::default(), |c| {
        c.netsplit_delay_ms = Some(u64::MAX);
    });
    w.attach_p10_peer(peer());
    tree(&mut w);
    let alice = client(&mut w, "h2", "alice");
    let dave = client(&mut w, "h3", "dave");
    settle(&mut w, seed, "heal_lowers: before");
    w.partition(&[
        vec!["h1".into(), "h2".into()],
        vec!["h3".into(), "h4".into()],
    ]);
    w.run_for_ms(8_000);
    send(&mut w, dave, "JOIN #lower");
    w.run_for_ms(200);
    send(&mut w, dave, "MODE #lower +n");
    w.run_for_ms(3_000);
    send(&mut w, alice, "JOIN #lower");
    w.run_for_ms(200);
    send(&mut w, alice, "MODE #lower +t");
    w.run_for_ms(2_000);
    let older = chan(&w, "h3", "#lower").expect("#lower").created.wall_ms / 1000;
    let newer = chan(&w, "h1", "#lower").expect("#lower").created.wall_ms / 1000;
    assert!(older < newer, "seed {seed}: {older} {newer}");
    assert_eq!(
        w.p10_peer()
            .expect("peer")
            .mirror
            .channel("#lower")
            .map(|c| c.ts),
        Some(newer),
        "seed {seed}"
    );
    let from = w.p10_peer().expect("peer").received.len();
    w.heal();
    settle(&mut w, seed, "heal_lowers");
    let peer = w.p10_peer().expect("peer");
    let lines = &peer.received[from..];
    assert!(
        lines.iter().all(|l| !l.contains(" B #lower ")),
        "seed {seed}: {lines:#?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" M #lower ") && l.ends_with(&format!(" {older}"))),
        "seed {seed}: {lines:#?}"
    );
    let c = peer.mirror.channel("#lower").expect("#lower on the tree");
    assert_eq!(c.ts, older, "seed {seed}");
    let mesh = chan(&w, "h4", "#lower").expect("#lower");
    assert_eq!(mesh.created.wall_ms / 1000, older, "seed {seed}");
    assert!(
        mesh.modes.no_external && !mesh.modes.topic_ops,
        "seed {seed}"
    );
    assert!(
        c.modes.flags.contains(&'n') && !c.modes.flags.contains(&'t'),
        "seed {seed}: {c:?}"
    );
    w.trace_hash()
}

/// The services server's `MODE` with an older TS (GNUWorld's `Mode(chan, "+R", channelTS)`) through one gateway: the
/// mesh takes the TS and keeps every member's op. After the border moves to another gateway, that gateway's net
/// burst carries the same TS, so the tree's channel is not wiped: its op and `+R` stay.
fn mode_ts_reaches_the_next_gateway_without_a_wipe(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let bob = client(&mut w, "h4", "bob");
    send(&mut w, bob, "JOIN #c");
    let carol = w.with_p10_peer(|p, now| {
        let carol = p.add_user(None, &NewUser::plain("carol"), now);
        p.join(carol, "#c", now);
        carol
    });
    settle(&mut w, seed, "mode_ts_moves: joined");
    let svc = sn(SERVICES_NUM);
    let ts = chan(&w, "h2", "#c").expect("#c").created.wall_ms / 1000 - 100;
    w.with_p10_peer(|p, now| {
        p.send_line(&format!("{svc} M #c +Ro {carol} {ts}"), now);
    });
    settle(&mut w, seed, "mode_ts_moves: +R with an older TS");
    let op_of = |w: &World, node: &str, nick: &str| {
        let s = w.node(node).expect("alive").state();
        let sid = s.nicks[&rules::casefold_rfc1459(nick)];
        s.channels["#c"].members[&sid].op
    };
    for n in ["h2", "h3"] {
        let c = chan(&w, n, "#c").expect("#c");
        assert_eq!(c.created.wall_ms / 1000, ts, "seed {seed}: {n}");
        assert!(c.modes.registered, "seed {seed}: {n}");
        assert!(
            op_of(&w, n, "bob") && op_of(&w, n, "carol"),
            "seed {seed}: {n}"
        );
    }
    let from = w.p10_peer().expect("peer").received.len();
    propose(&mut w, 2, "h3");
    settle(&mut w, seed, "mode_ts_moves: moved to h3");
    assert_eq!(w.p10_linked_node(), Some("h3"));
    let peer = w.p10_peer().expect("peer");
    assert_eq!(peer.links, 2);
    let c = peer.mirror.channel("#c").expect("#c on the tree");
    assert_eq!(c.ts, ts, "seed {seed}");
    assert!(c.modes.flags.contains(&'R'), "seed {seed}: {c:?}");
    let bob_n = peer.user("bob").expect("bob");
    assert!(
        c.members[&carol].op.is_some() && c.members[&bob_n].op.is_some(),
        "seed {seed}: {c:?}"
    );
    let lines = &peer.received[from..];
    assert!(
        lines.iter().all(|l| !l.contains(" M #c -")),
        "seed {seed}: nothing is taken off: {lines:#?}"
    );
    assert!(
        op_of(&w, "h4", "carol") && op_of(&w, "h1", "bob"),
        "seed {seed}"
    );
    w.trace_hash()
}

/// GNUWorld flows: a directed `LOGIN` to `X@services`, X's notice back and an `AC` visible network-wide, X joining
/// with op by `BURST`, X's modes and kick, the services server's `OPMODE`/`CLEARMODE`, and a `KILL` of a mesh user
/// by the U:lined services server.
fn gnuworld_flows(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    let x = tree(&mut w);
    let alice = client(&mut w, "h2", "alice");
    let bob = client(&mut w, "h3", "bob");
    let eve = client(&mut w, "h4", "eve");
    for c in [alice, bob, eve] {
        send(&mut w, c, "JOIN #chan");
        w.run_for_ms(100);
    }
    settle(&mut w, seed, "gnuworld: joined");
    send(
        &mut w,
        alice,
        &format!("PRIVMSG X@{SERVICES} :login alice secret"),
    );
    w.run_for_ms(500);
    let peer = w.p10_peer().expect("peer");
    let alice_n = peer.user("alice").expect("alice on the tree");
    assert!(
        peer.messages()
            .iter()
            .any(|(from, target, text)| *from == alice_n.to_string()
                && *target == format!("X@{SERVICES}")
                && text == "login alice secret"),
        "{:?}",
        peer.messages()
    );
    let svc = sn(SERVICES_NUM);
    let ts = chan(&w, "h1", "#chan").expect("#chan").created.wall_ms / 1000;
    w.client_take_lines(alice);
    w.with_p10_peer(|p, now| {
        p.privmsg(
            x,
            &alice_n.to_string(),
            "AUTHENTICATION SUCCESSFUL as alice",
            true,
        );
        p.account(svc, alice_n, "alice", now);
        p.burst_channel(
            svc,
            "#chan",
            ts,
            modes("", None),
            vec![opped(x)],
            vec![],
            now,
        );
    });
    settle(&mut w, seed, "gnuworld: login and join");
    let alice_lines = w.client_take_lines(alice);
    assert!(
        alice_lines
            .iter()
            .any(|l| l.starts_with(":X!") && l.contains("NOTICE alice :AUTHENTICATION")),
        "{alice_lines:?}"
    );
    let lines = lines_after(&mut w, eve, "WHOIS alice", 300);
    assert!(
        lines.iter().any(|l| l.contains(" 330 eve alice alice ")),
        "{lines:?}"
    );
    let bob_n = w.p10_peer().expect("peer").user("bob").expect("bob");
    let eve_n = w.p10_peer().expect("peer").user("eve").expect("eve");
    w.client_take_lines(bob);
    w.with_p10_peer(|p, now| {
        p.mode(
            Source::User(x),
            "#chan",
            vec![op(alice_n, true), flag('R', true)],
            now,
        );
        p.kick(Source::User(x), "#chan", bob_n, "banned by X", now);
        p.opmode(
            Source::Server(svc),
            "#chan",
            vec![flag('m', true), op(eve_n, true)],
            now,
        );
    });
    settle(&mut w, seed, "gnuworld: modes and kick");
    let c = chan(&w, "h4", "#chan").expect("#chan");
    assert!(c.modes.moderated && c.modes.registered, "{c:?}");
    let bob_lines = w.client_take_lines(bob);
    assert!(
        bob_lines
            .iter()
            .any(|l| l.contains("KICK #chan bob :banned by X")),
        "{bob_lines:?}"
    );
    w.with_p10_peer(|p, now| p.clearmode(Source::Server(svc), "#chan", "mo", now));
    settle(&mut w, seed, "gnuworld: clearmode");
    let c = chan(&w, "h2", "#chan").expect("#chan");
    assert!(!c.modes.moderated && c.members.values().all(|m| !m.op));
    w.with_p10_peer(|p, now| p.kill(Source::Server(svc), eve_n, "services kill", now));
    settle(&mut w, seed, "gnuworld: kill");
    assert!(w.client_closed(eve).is_some(), "eve's connection is closed");
    let lines = lines_after(&mut w, alice, "WHOIS eve", 300);
    assert!(
        lines.iter().any(|l| l.contains(" 401 alice eve ")),
        "{lines:?}"
    );
    w.trace_hash()
}

/// A channel `#ddtestg` that alice (h2) and bob (h3) joined, and the services server's numeric.
fn uworld_mode_world(seed: u64) -> (World, ConnId, ConnId, ServerNumeric) {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let alice = client(&mut w, "h2", "alice");
    let bob = client(&mut w, "h3", "bob");
    for c in [alice, bob] {
        send(&mut w, c, "JOIN #ddtestg");
        w.run_for_ms(100);
    }
    settle(&mut w, seed, "uworld mode: joined");
    (w, alice, bob, sn(SERVICES_NUM))
}

/// GNUWorld's `CLEARMODE`, `M +m` and `KICK` from its (uworld) server, as it writes them: the `MODE` without a channel
/// TS and with trailing spaces (`A0 M #chan +m   `), which ircu2's `ms_mode` applies with a server's rights. Members
/// see each line in turn, as ircu2 sends them (a server's mode under `HIS_MODEWHO` names the member's own server),
/// also on a channel the `KICK` empties; the channel is `+m` everywhere and the tree agrees.
fn uworld_mode_without_ts(seed: u64) -> [u8; 32] {
    let (mut w, alice, bob, svc) = uworld_mode_world(seed);
    w.client_take_lines(alice);
    w.with_p10_peer(|p, now| p.send_line(&format!("{svc} M #ddtestg +m   "), now));
    settle(&mut w, seed, "uworld mode: +m");
    assert!(
        chan(&w, "h4", "#ddtestg")
            .expect("#ddtestg")
            .modes
            .moderated
    );
    let lines = w.client_take_lines(alice);
    assert_eq!(lines, [":h2.simnet MODE #ddtestg +m"], "alice");

    let bob_n = w.p10_peer().expect("peer").user("bob").expect("bob");
    w.with_p10_peer(|p, now| {
        p.send_line(&format!("{svc} CM #ddtestg ovpsmikbl"), now);
        p.send_line(&format!("{svc} M #ddtestg +m   "), now);
        p.send_line(&format!("{svc} K #ddtestg {bob_n} :go away"), now);
    });
    settle(&mut w, seed, "uworld mode: clearmode, mode, kick");
    assert!(
        chan(&w, "h4", "#ddtestg")
            .expect("#ddtestg")
            .modes
            .moderated
    );
    let lines = w.client_take_lines(alice);
    assert_eq!(
        lines,
        [
            ":h2.simnet MODE #ddtestg -mo alice",
            ":h2.simnet MODE #ddtestg +m",
            ":h2.simnet KICK #ddtestg bob :go away",
        ],
        "alice"
    );

    // A channel the KICK empties: its last member still sees the mode before the KICK.
    send(&mut w, bob, "JOIN #ddempty");
    settle(&mut w, seed, "uworld mode: #ddempty");
    w.client_take_lines(bob);
    w.with_p10_peer(|p, now| {
        p.send_line(&format!("{svc} CM #ddempty ovpsmikbl"), now);
        p.send_line(&format!("{svc} M #ddempty +m   "), now);
        p.send_line(&format!("{svc} K #ddempty {bob_n} :closed"), now);
    });
    settle(&mut w, seed, "uworld mode: emptied");
    assert!(chan(&w, "h4", "#ddempty").is_none());
    let lines = w.client_take_lines(bob);
    assert_eq!(
        lines,
        [
            ":h3.simnet MODE #ddempty -o bob",
            ":h3.simnet MODE #ddempty +m",
            ":h3.simnet KICK #ddempty bob :closed",
        ],
        "bob"
    );
    w.trace_hash()
}

/// GNUWorld's `M #chan -b *!*@*` from its (uworld) server takes every ban the mask covers, as on an ircu2 server
/// receiving it (`apply_ban`, for every source): the mesh removes both bans, members see them removed, and the tree,
/// which applied the mask as written, is told which went and agrees. A `+b` an existing ban covers is dropped, and a
/// `+b` covering bans replaces them.
fn uworld_minus_b_takes_covered_bans(seed: u64) -> [u8; 32] {
    let (mut w, alice, _bob, svc) = uworld_mode_world(seed);
    let bans = |w: &World| -> Vec<String> {
        let mut v: Vec<String> = chan(w, "h4", "#ddtestg")
            .expect("#ddtestg")
            .bans
            .values()
            .map(|e| e.mask.clone())
            .collect();
        v.sort();
        v
    };
    let tree_bans = |w: &World| -> Vec<String> {
        let mut v = w
            .p10_peer()
            .expect("peer")
            .mirror
            .channel("#ddtestg")
            .expect("#ddtestg")
            .bans
            .clone();
        v.sort();
        v
    };
    send(&mut w, alice, "MODE #ddtestg +bb *!*@spec.example nick!*@*");
    settle(&mut w, seed, "uworld -b: bans set");
    assert_eq!(bans(&w).len(), 2);
    w.client_take_lines(alice);
    w.with_p10_peer(|p, now| p.send_line(&format!("{svc} M #ddtestg -b *!*@*"), now));
    settle(&mut w, seed, "uworld -b: -b *!*@*");
    assert!(bans(&w).is_empty());
    assert!(tree_bans(&w).is_empty());
    let lines = w.client_take_lines(alice);
    assert_eq!(
        lines,
        [":h2.simnet MODE #ddtestg -bb *!*@spec.example nick!*@*"],
        "alice"
    );

    send(&mut w, alice, "MODE #ddtestg +b *!*@*.example");
    settle(&mut w, seed, "uworld -b: wide ban");
    w.client_take_lines(alice);
    w.with_p10_peer(|p, now| p.send_line(&format!("{svc} M #ddtestg +b x!*@a.example"), now));
    settle(&mut w, seed, "uworld -b: covered +b");
    assert_eq!(bans(&w), ["*!*@*.example"]);
    assert_eq!(tree_bans(&w), ["*!*@*.example"]);
    assert!(w.client_take_lines(alice).is_empty(), "alice");
    w.with_p10_peer(|p, now| p.send_line(&format!("{svc} M #ddtestg +b *!*@*"), now));
    settle(&mut w, seed, "uworld -b: covering +b");
    assert_eq!(bans(&w), ["*!*@*"]);
    assert_eq!(tree_bans(&w), ["*!*@*"]);
    let lines = w.client_take_lines(alice);
    assert_eq!(
        lines,
        [":h2.simnet MODE #ddtestg -b+b *!*@*.example *!*@*"],
        "alice"
    );
    w.trace_hash()
}

/// The same `CLEARMODE`, `M +m` and `KICK` on a channel that is already `+m`, their three events reaching alice's
/// server in one read (one view flush): she still sees each change in turn, `-m` and `+m` as two lines before the
/// `KICK`, as ircu2 sends them.
fn uworld_mode_coalesced(seed: u64) -> [u8; 32] {
    let (mut w, alice, _bob, svc) = uworld_mode_world(seed);
    w.with_p10_peer(|p, now| p.send_line(&format!("{svc} M #ddtestg +m   "), now));
    settle(&mut w, seed, "uworld mode coalesced: +m");
    w.client_take_lines(alice);
    let bob_n = w.p10_peer().expect("peer").user("bob").expect("bob");
    w.pause("h2");
    w.with_p10_peer(|p, now| {
        p.send_line(&format!("{svc} CM #ddtestg ovpsmikbl"), now);
        p.send_line(&format!("{svc} M #ddtestg +m   "), now);
        p.send_line(&format!("{svc} K #ddtestg {bob_n} :go away"), now);
    });
    w.run_for_ms(1000);
    w.resume_coalesced("h2");
    settle(&mut w, seed, "uworld mode coalesced: clearmode, mode, kick");
    let lines = w.client_take_lines(alice);
    assert_eq!(
        lines,
        [
            ":h2.simnet MODE #ddtestg -mo alice",
            ":h2.simnet MODE #ddtestg +m",
            ":h2.simnet KICK #ddtestg bob :go away",
        ],
        "alice"
    );
    w.trace_hash()
}

/// The lines the tree received since `from`, sent by the mesh users `who` (by numnick), without the channel
/// timestamp a `MODE` ends with: what to compare in order.
fn lines_from(w: &World, from: usize, who: &[ClientNumeric]) -> Vec<String> {
    let names: Vec<String> = who.iter().map(ToString::to_string).collect();
    w.p10_peer().expect("peer").received[from..]
        .iter()
        .filter_map(|l| {
            let (source, rest) = l.split_once(' ')?;
            let i = names.iter().position(|n| n == source)?;
            let rest = match rest.strip_prefix("M ") {
                Some(mode) => format!(
                    "M {}",
                    mode.rsplit_once(' ').map_or(mode, |(m, ts)| {
                        if ts.bytes().all(|b| b.is_ascii_digit()) {
                            m
                        } else {
                            mode
                        }
                    })
                ),
                None => rest.to_string(),
            };
            Some(format!("{i} {rest}"))
        })
        .collect()
}

/// Mesh changes that reach the gateway in one read (h1 paused while the clients of h2 send them, then each link's
/// waiting bytes read at once, as a stalled reader drains its socket) go to the P10 tree one by one, in order, as
/// ircu2 relays each command: a change and its undoing both go out, a `KICK` after a `MODE -o` comes after it, and a
/// message before the sender's `QUIT` is relayed before it. With `clones` users of the tree the state is large enough
/// for the coalescing window, which only net changes wait for.
fn in_order_coalesced(seed: u64, clones: u32) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    if clones > 0 {
        w.with_p10_peer(|p, now| {
            for i in 0..clones {
                p.add_user(
                    Some(sn(LEAF_NUM)),
                    &NewUser::plain(&format!("clone{i}")),
                    now,
                );
            }
        });
    }
    let alice = client(&mut w, "h2", "alice");
    let bob = client(&mut w, "h2", "bob");
    for c in [alice, bob] {
        send(&mut w, c, "JOIN #io");
        w.run_for_ms(100);
    }
    send(&mut w, alice, "MODE #io +m");
    settle(&mut w, seed, "in order: joined");
    if clones > 0 {
        // The window is ten times a whole diff's cost of 1 µs per user and channel, past 1 ms (`border.rs`).
        let s = w.node("h1").expect("h1").state();
        assert!(s.users.len() + s.channels.len() > 1_000, "{clones} clones");
    }
    let a = w.p10_peer().expect("peer").user("alice").expect("alice");
    let b = w.p10_peer().expect("peer").user("bob").expect("bob");
    let x = w.p10_peer().expect("peer").user("X").expect("X");
    // Every phase: h1 stalls, hub2's clients send, h1 reads what waited at once.
    let phase = |w: &mut World, what: &str, sends: &[(ConnId, &str)]| -> Vec<String> {
        let from = w.p10_peer().expect("peer").received.len();
        w.pause("h1");
        for (c, line) in sends {
            send(w, *c, line);
        }
        w.run_for_ms(300);
        w.resume_coalesced("h1");
        settle(w, seed, what);
        lines_from(w, from, &[a, b])
    };
    let lines = phase(&mut w, "-m +m", &[(alice, "MODE #io -m\r\nMODE #io +m")]);
    assert_eq!(lines, ["0 M #io -m", "0 M #io +m"], "-m +m");
    let lines = phase(
        &mut w,
        "+o -o",
        &[(alice, "MODE #io +o bob\r\nMODE #io -o bob")],
    );
    assert_eq!(
        lines,
        [format!("0 M #io +o {b}"), format!("0 M #io -o {b}")],
        "+o -o"
    );
    let lines = phase(
        &mut w,
        "join part",
        &[(bob, "JOIN #io2\r\nPART #io2 :later")],
    );
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("1 C #io2 "), "{lines:?}");
    assert_eq!(lines[1], "1 L #io2 :later");
    send(&mut w, alice, "MODE #io +o bob");
    settle(&mut w, seed, "in order: bob opped");
    let lines = phase(
        &mut w,
        "-o kick",
        &[(alice, "MODE #io -o bob\r\nKICK #io bob :out")],
    );
    assert_eq!(
        lines,
        [format!("0 M #io -o {b}"), format!("0 K #io {b} :out")],
        "-o kick"
    );
    let lines = phase(
        &mut w,
        "two topics",
        &[(alice, "TOPIC #io :one\r\nTOPIC #io :two")],
    );
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].starts_with("0 T #io ") && lines[0].ends_with(" :one"),
        "{lines:?}"
    );
    assert!(
        lines[1].starts_with("0 T #io ") && lines[1].ends_with(" :two"),
        "{lines:?}"
    );
    let lines = phase(
        &mut w,
        "nick message quit",
        &[(bob, "NICK bobby\r\nPRIVMSG X :hello\r\nQUIT :bye")],
    );
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[0].starts_with("1 N bobby "), "{lines:?}");
    assert_eq!(lines[1], format!("1 P {x} :hello"));
    assert!(lines[2].starts_with("1 Q :"), "{lines:?}");
    w.trace_hash()
}

/// X invites a mesh user over P10 (`<X> I alice #chan <chan-ts>`, GNUWorld's `INVITE`): ircu2's `ms_invite` sends
/// the target `:X!user@host INVITE alice :#chan` whatever the channel's modes, and the invite lets it past `+i`.
/// The channel's operators with `invite-notify` see `:X!user@host INVITE alice #chan`.
fn gnuworld_invites(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    let x = tree(&mut w);
    let alice = client(&mut w, "h2", "alice");
    let bob = w.client_open("h3");
    w.client_send(
        bob,
        b"CAP REQ :invite-notify\r\nNICK bob\r\nUSER bob 0 * :Real bob\r\nCAP END\r\n",
    );
    w.run_for_ms(200);
    send(&mut w, bob, "JOIN #chan");
    send(&mut w, bob, "JOIN #closed");
    w.run_for_ms(100);
    send(&mut w, bob, "MODE #closed +i");
    settle(&mut w, seed, "gnuworld invites: channels");

    // A channel without +i: the INVITE line still reaches alice.
    w.client_take_lines(alice);
    w.client_take_lines(bob);
    w.with_p10_peer(|p, now| p.invite(x, "alice", "#chan", now));
    settle(&mut w, seed, "gnuworld invites: #chan");
    let invite = ":X!X@channels.p10.test INVITE alice :#chan".to_string();
    let lines = w.client_take_lines(alice);
    assert!(lines.contains(&invite), "alice: {lines:?}");
    let lines = w.client_take_lines(bob);
    assert!(
        lines.contains(&":X!X@channels.p10.test INVITE alice #chan".to_string()),
        "bob: {lines:?}"
    );

    // A +i channel: refused before the invite, joined after it.
    let lines = lines_after(&mut w, alice, "JOIN #closed", 300);
    assert!(
        lines.iter().any(|l| l.contains(" 473 alice #closed ")),
        "{lines:?}"
    );
    w.with_p10_peer(|p, now| p.invite(x, "alice", "#closed", now));
    settle(&mut w, seed, "gnuworld invites: #closed");
    let lines = w.client_take_lines(alice);
    assert!(
        lines.contains(&":X!X@channels.p10.test INVITE alice :#closed".to_string()),
        "alice: {lines:?}"
    );
    let lines = lines_after(&mut w, alice, "JOIN #closed", 300);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with(":alice!") && l.contains(" JOIN ")),
        "{lines:?}"
    );
    settle(&mut w, seed, "gnuworld invites: joined");
    assert!(chan(&w, "h4", "#closed").expect("#closed").members.len() == 2);
    w.trace_hash()
}

/// ircu2's `ms_invite` checks on a P10 invite (`ircd/m_invite.c:266-285`): an invite with a TS newer than the
/// channel's is dropped, an older one goes through; one from a user who is not on the channel and not a channel
/// service is dropped until the user joins; an invite to a channel that does not exist still reaches the target as
/// the line alone.
fn gnuworld_invite_checks(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    let x = tree(&mut w);
    let carol = w.with_p10_peer(|p, now| p.add_user(None, &NewUser::plain("carol"), now));
    let alice = client(&mut w, "h2", "alice");
    let bob = client(&mut w, "h3", "bob");
    send(&mut w, bob, "JOIN #chan");
    settle(&mut w, seed, "invite checks: channel");
    let ts = w
        .p10_peer()
        .expect("peer")
        .mirror
        .channel("#chan")
        .expect("#chan")
        .ts;
    let from_x = ":X!X@channels.p10.test INVITE alice :#chan".to_string();
    let invited = |w: &World| {
        chan(w, "h2", "#chan")
            .expect("#chan")
            .invites
            .iter()
            .any(|s| {
                w.node("h2")
                    .is_some_and(|n| n.state().users[s].nick == "alice")
            })
    };

    // Channel TS: a newer one is dropped, the channel's own goes through.
    w.client_take_lines(alice);
    w.with_p10_peer(|p, now| p.invite_with_ts(x, "alice", "#chan", Some(ts + 1), now));
    settle(&mut w, seed, "invite checks: newer TS");
    let lines = w.client_take_lines(alice);
    assert!(!lines.iter().any(|l| l.contains(" INVITE ")), "{lines:?}");
    assert!(!invited(&w));
    w.with_p10_peer(|p, now| p.invite_with_ts(x, "alice", "#chan", Some(ts), now));
    settle(&mut w, seed, "invite checks: channel TS");
    let lines = w.client_take_lines(alice);
    assert!(lines.contains(&from_x), "{lines:?}");
    assert!(invited(&w));

    // Not on the channel, not a channel service: dropped; on it, through.
    w.with_p10_peer(|p, now| p.invite(carol, "alice", "#chan", now));
    settle(&mut w, seed, "invite checks: not on the channel");
    let lines = w.client_take_lines(alice);
    assert!(!lines.iter().any(|l| l.contains(" INVITE ")), "{lines:?}");
    w.with_p10_peer(|p, now| p.join(carol, "#chan", now));
    settle(&mut w, seed, "invite checks: carol joined");
    w.client_take_lines(alice);
    w.with_p10_peer(|p, now| p.invite(carol, "alice", "#chan", now));
    settle(&mut w, seed, "invite checks: on the channel");
    let lines = w.client_take_lines(alice);
    assert!(
        lines.contains(&":carol!carol@carol.p10.test INVITE alice :#chan".to_string()),
        "{lines:?}"
    );

    // No such channel: the line alone.
    w.with_p10_peer(|p, now| p.invite(x, "alice", "#nowhere", now));
    settle(&mut w, seed, "invite checks: no channel");
    let lines = w.client_take_lines(alice);
    assert!(
        lines.contains(&":X!X@channels.p10.test INVITE alice :#nowhere".to_string()),
        "{lines:?}"
    );
    assert!(chan(&w, "h2", "#nowhere").is_none());
    w.trace_hash()
}

/// A mesh user's `INVITE` of a P10 user reaches the tree as ircu2 relays one toward the target's server (`m_invite`,
/// `ircd/m_invite.c:183-185`): `<inviter> I <nick> <#chan> <channel TS>`, which the tree applies (`ms_invite`), so
/// the P10 user joins past `+i`. An invite of a mesh user, or of a P10 user that apply refused, sends nothing.
fn mesh_invites_p10_user(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let carol = w.with_p10_peer(|p, now| p.add_user(None, &NewUser::plain("carol"), now));
    let alice = client(&mut w, "h2", "alice");
    let bob = client(&mut w, "h3", "bob");
    send(&mut w, alice, "JOIN #closed");
    w.run_for_ms(100);
    send(&mut w, alice, "MODE #closed +i");
    settle(&mut w, seed, "mesh invites: channel");
    let ts = w
        .p10_peer()
        .expect("peer")
        .mirror
        .channel("#closed")
        .expect("#closed")
        .ts;
    let alice_n = w.p10_peer().expect("peer").user("alice").expect("alice");

    // Refused before the invite (ircu2 `can_join`: ERR_INVITEONLYCHAN).
    assert!(!w.with_p10_peer(|p, now| p.join_checked(carol, "#closed", now)));

    // A mesh target, and a refused invite (bob is no channel operator): nothing for the tree.
    let mark = w.p10_peer().expect("peer").received.len();
    send(&mut w, alice, "INVITE bob #closed");
    send(&mut w, bob, "INVITE carol #closed");
    settle(&mut w, seed, "mesh invites: none for the tree");
    let lines = received_since(&w, mark);
    assert!(
        !lines.iter().any(|l| l.split(' ').nth(1) == Some("I")),
        "seed {seed}: {lines:?}"
    );

    let mark = w.p10_peer().expect("peer").received.len();
    send(&mut w, alice, "INVITE carol #closed");
    settle(&mut w, seed, "mesh invites: carol invited");
    let invites: Vec<String> = received_since(&w, mark)
        .into_iter()
        .filter(|l| l.split(' ').nth(1) == Some("I"))
        .collect();
    assert_eq!(
        invites,
        [format!("{alice_n} I carol #closed {ts}")],
        "seed {seed}"
    );
    assert!(w.with_p10_peer(|p, now| p.join_checked(carol, "#closed", now)));
    settle(&mut w, seed, "mesh invites: carol joined");
    assert_eq!(
        chan(&w, "h4", "#closed").expect("#closed").members.len(),
        2,
        "seed {seed}"
    );
    assert!(w.p10_peer().expect("peer").violations.is_empty());
    w.trace_hash()
}

/// ccontrol's limits check, as the network config would name it.
fn limits_check() -> RegCheck {
    RegCheck {
        name: "limits".into(),
        server: CCONTROL.into(),
        kind: CheckKind::Dronecheck,
        hold: CheckHold::Soft,
        timeout_ms: 5_000,
        wait_for_sasl: true,
        on_unreachable: OnUnreachable::Accept,
        query: None,
    }
}

/// The tree with a ccontrol-like check service refusing [`OVER_LIMIT`], and config 2 with the limits check.
fn checks_world(seed: u64) -> World {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    w.with_p10_peer(|p, now| {
        let server = p.add_server(CCONTROL, CCONTROL_NUM, None, true, now);
        p.checks = Some(CheckService {
            server,
            refuse: [OVER_LIMIT.to_string()].into_iter().collect(),
            url: LIMITS_URL.into(),
            queries: Vec::new(),
        });
    });
    settle(&mut w, seed, "checks: linked");
    propose_with(&mut w, 2, "h1", vec![limits_check()]);
    w
}

/// A client `nick` on `node` from `ip` that sent `NICK`/`USER`; what it got within `ms`.
fn connect_from(w: &mut World, node: &str, ip: &str, nick: &str, ms: u64) -> (ConnId, Vec<String>) {
    let c = w.client_open_from(node, Some(ip));
    w.client_send(
        c,
        format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\n").as_bytes(),
    );
    w.run_for_ms(ms);
    (c, w.client_take_lines(c))
}

/// Registration checks against a ccontrol-like service behind the border: clients of the hubs are checked through
/// the gateway (`CHECK <nick> <user> <ip> <host> * :<realname>` reaches the service), a normal one registers, one from
/// an address over its limit is refused with ccontrol's reason.
fn checks_refuse_and_accept(seed: u64) -> [u8; 32] {
    let mut w = checks_world(seed);
    for (node, ip, nick) in [
        ("h4", "198.51.100.21", "alice"),
        ("h3", "198.51.100.22", "bob"),
    ] {
        let (_, lines) = connect_from(&mut w, node, ip, nick, 1_000);
        assert!(
            lines.iter().any(|l| l.contains(" 001 ")),
            "{nick} on {node}: {lines:?}"
        );
    }
    let queries = w
        .p10_peer()
        .expect("peer")
        .checks
        .clone()
        .expect("svc")
        .queries;
    assert_eq!(queries.len(), 2, "{queries:?}");
    assert!(
        queries
            .iter()
            .any(|(routing, q)| routing.starts_with("iauth:")
                && q == "CHECK bob bob 198.51.100.22 198.51.100.22 * :Real bob"),
        "{queries:?}"
    );
    for (node, nick) in [("h4", "carol"), ("h2", "dave")] {
        let (c, lines) = connect_from(&mut w, node, OVER_LIMIT, nick, 1_000);
        let reason = format!("Connection limit exceeded from {OVER_LIMIT}{LIMITS_URL}");
        assert!(
            lines.iter().any(
                |l| l.starts_with(&format!("ERROR :Closing Link: {nick} by "))
                    && l.ends_with(&format!("({reason})"))
            ),
            "{nick} on {node}: {lines:?}"
        );
        assert!(lines.iter().all(|l| !l.contains(" 001 ")), "{lines:?}");
        assert!(w.client_closed(c).is_some(), "{nick} closed");
    }
    settle(&mut w, seed, "checks: refused");
    w.trace_hash()
}

/// The password of the services' account `alice` (id 42).
const ALICE_PASSWORD: &str = "wonderland";
/// ircu2's `904` text without a SASL server.
const LOGIN_SERVER_GONE: &str =
    ":The login server is currently disconnected.  Please excuse the inconvenience.";

/// The tree with a GNUWorld-like SASL service on the services server, named by the P10 network config (`CF
/// sasl.server`, `sasl.mechanisms`), and every node relaying SASL to it (`[sasl] backend = "p10"`).
fn sasl_world(seed: u64) -> World {
    let options = WorldOptions {
        sasl_p10: true,
        ..WorldOptions::default()
    };
    let mut w = world_with(seed, "h1", options);
    w.attach_p10_peer(peer());
    tree(&mut w);
    w.with_p10_peer(|p, _| {
        p.sasl = Some(SaslService {
            server: sn(SERVICES_NUM),
            accounts: [("alice".to_string(), (ALICE_PASSWORD.to_string(), 42))]
                .into_iter()
                .collect(),
            open: Default::default(),
            queries: Vec::new(),
        });
    });
    settle(&mut w, seed, "sasl: linked");
    w.with_p10_peer(|p, now| {
        p.send_raw(&format!("{} CF {now} sasl.server :{SERVICES}", sn(HUB_NUM)));
        p.send_raw(&format!("{} CF {now} sasl.mechanisms :PLAIN", sn(HUB_NUM)));
    });
    // Every node has asked the border whether SASL can be relayed.
    w.run_for_ms(12_000);
    w
}

/// PLAIN `name` (as authzid and authcid) with `password`, base64.
fn plain_response(name: &str, password: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(format!("{name}\0{name}\0{password}"))
}

/// A client `nick` on `node` that negotiated `sasl` and sent `NICK`/`USER`; what it got.
fn sasl_client(w: &mut World, node: &str, nick: &str) -> (ConnId, Vec<String>) {
    let c = w.client_open(node);
    w.client_send(
        c,
        format!("CAP LS 302\r\nCAP REQ :sasl\r\nNICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\n")
            .as_bytes(),
    );
    w.run_for_ms(500);
    (c, w.client_take_lines(c))
}

/// `AUTHENTICATE <arg>` from `c`; what it got within `ms`.
fn authenticate(w: &mut World, c: ConnId, arg: &str, ms: u64) -> Vec<String> {
    w.client_send(c, format!("AUTHENTICATE {arg}\r\n").as_bytes());
    w.run_for_ms(ms);
    w.client_take_lines(c)
}

/// SASL relayed through the border to a GNUWorld-like X: clients of hubs log in with PLAIN before registration (the
/// account and its id reach every node) and after it (named by numnick, `AC` then `OK`); a wrong password is `904`
/// with X's reason; `*` aborts; the P10 link going mid-exchange, and then the border itself, answer
/// `904 :The login server is currently disconnected…`.
fn sasl_relay_flows(seed: u64) -> [u8; 32] {
    let mut w = sasl_world(seed);
    let (alice, lines) = sasl_client(&mut w, "h4", "alice");
    assert!(
        lines.iter().any(|l| l.contains(" sasl=PLAIN "))
            && lines.iter().any(|l| l.contains("ACK :sasl")),
        "{lines:?}"
    );
    assert_eq!(
        authenticate(&mut w, alice, "PLAIN", 1_000),
        ["AUTHENTICATE +"]
    );
    let lines = authenticate(
        &mut w,
        alice,
        &plain_response("alice", ALICE_PASSWORD),
        1_000,
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" 903 alice :SASL authentication successful")),
        "{lines:?}"
    );
    w.client_send(alice, b"CAP END\r\n");
    w.run_for_ms(1_000);
    let lines = w.client_take_lines(alice);
    assert!(
        lines.iter().any(|l| l.contains(" 900 alice alice!alice@"))
            && lines.iter().any(|l| l.contains(" 001 alice ")),
        "{lines:?}"
    );
    let queries = w
        .p10_peer()
        .expect("peer")
        .sasl
        .clone()
        .expect("svc")
        .queries;
    assert!(
        queries
            .first()
            .is_some_and(|(routing, q)| routing.starts_with("sasl:")
                && q.starts_with("SASL 10.")
                && q.ends_with(" _ PLAIN")),
        "{queries:?}"
    );

    // A wrong password: X's reason.
    let (bob, _) = sasl_client(&mut w, "h2", "bob");
    authenticate(&mut w, bob, "PLAIN", 1_000);
    let lines = authenticate(&mut w, bob, &plain_response("alice", "nope"), 1_000);
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with(" 904 bob :AUTHENTICATION FAILED as alice")),
        "{lines:?}"
    );

    // An abort.
    let (carol, _) = sasl_client(&mut w, "h3", "carol");
    assert_eq!(
        authenticate(&mut w, carol, "PLAIN", 1_000),
        ["AUTHENTICATE +"]
    );
    let lines = authenticate(&mut w, carol, "*", 1_000);
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with(" 906 carol :SASL authentication aborted")),
        "{lines:?}"
    );

    // A registered user, named by numnick: X sets the account with `AC`, then answers `OK`.
    let dave = client(&mut w, "h2", "dave");
    w.client_send(dave, b"CAP REQ :sasl\r\n");
    w.run_for_ms(500);
    w.client_take_lines(dave);
    assert_eq!(
        authenticate(&mut w, dave, "PLAIN", 1_000),
        ["AUTHENTICATE +"]
    );
    let lines = authenticate(
        &mut w,
        dave,
        &plain_response("alice", ALICE_PASSWORD),
        1_000,
    );
    assert!(
        lines.iter().any(|l| l.contains(" 900 dave dave!dave@"))
            && lines.iter().any(|l| l.contains(" 903 dave ")),
        "{lines:?}"
    );
    settle(&mut w, seed, "sasl: logged in");
    for node in NODES {
        let state = w.node(node).expect("node").state();
        let accounts: Vec<(&str, u64)> = state
            .users
            .values()
            .filter(|u| u.nick == "alice" || u.nick == "dave")
            .map(|u| (u.account.as_deref().unwrap_or(""), u.account_meta.id))
            .collect();
        assert_eq!(accounts.len(), 2, "{node}: {accounts:?}");
        assert!(
            accounts.iter().all(|(a, _)| *a == "alice"),
            "{node}: {accounts:?}"
        );
        assert!(accounts.contains(&("alice", 42)), "{node}: {accounts:?}");
    }

    // The P10 link goes mid-exchange: the border tells the client's server at its next sweep.
    let (erin, _) = sasl_client(&mut w, "h4", "erin");
    let (frank, _) = sasl_client(&mut w, "h3", "frank");
    assert_eq!(
        authenticate(&mut w, erin, "PLAIN", 1_000),
        ["AUTHENTICATE +"]
    );
    w.p10_set_enabled(false);
    w.run_for_ms(3_000);
    let lines = w.client_take_lines(erin);
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with(&format!(" 904 erin {LOGIN_SERVER_GONE}"))),
        "{lines:?}"
    );
    // The border gone too: no answer can come, the client is told so.
    w.kill("h1");
    let lines = authenticate(&mut w, frank, "PLAIN", 15_000);
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with(&format!(" 904 frank {LOGIN_SERVER_GONE}"))),
        "{lines:?}"
    );
    let failures: Vec<String> = mesh_failures(&w)
        .into_iter()
        .filter(|f| !f.starts_with("h1 "))
        .collect();
    assert!(failures.is_empty(), "{failures:?}");
    w.trace_hash()
}

/// The check service gone (its server squit, then the whole P10 link down): the check is unreachable and, as
/// iauthd-c's unlinked dronecheck, the client is accepted, even from an address the service would refuse.
fn checks_peer_gone(seed: u64) -> [u8; 32] {
    let mut w = checks_world(seed);
    w.with_p10_peer(|p, now| p.squit(sn(CCONTROL_NUM), "ccontrol gone", now));
    settle(&mut w, seed, "checks: ccontrol squit");
    for (node, nick) in [("h3", "erin"), ("h4", "frank")] {
        let (_, lines) = connect_from(&mut w, node, OVER_LIMIT, nick, 1_000);
        assert!(
            lines.iter().any(|l| l.contains(" 001 ")),
            "{nick} on {node}: {lines:?}"
        );
    }
    w.p10_set_enabled(false);
    w.run_for_ms(2_000);
    let (_, lines) = connect_from(&mut w, "h2", OVER_LIMIT, "gina", 1_000);
    assert!(lines.iter().any(|l| l.contains(" 001 ")), "gina: {lines:?}");
    assert!(
        w.p10_peer()
            .expect("peer")
            .checks
            .as_ref()
            .expect("svc")
            .queries
            .is_empty(),
        "nothing reached the service"
    );
    w.trace_hash()
}

/// There is no P10 spam filter: `SL` lines from any P10 server, with the `[sline]` table on, change no node's
/// S-lines and are counted by the border.
fn p10_slines_ignored(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    w.with_p10_peer(|p, now| {
        p.add_server(SPAMFILTER, SPAMFILTER_NUM, None, true, now);
    });
    settle(&mut w, seed, "sline: linked");
    propose_full(&mut w, 2, "h1", Vec::new(), Some(SlineConfig::default()));
    w.with_p10_peer(|p, now| {
        p.sline(sn(SERVICES_NUM), true, "A", "services (.*)", now);
        p.sline(
            sn(SPAMFILTER_NUM),
            true,
            "PC",
            "buy (cheap|free) ([a-z]+)",
            now,
        );
    });
    settle(&mut w, seed, "sline: SL sent");
    for n in NODES {
        let s = w.snapshot(n).expect("node").state;
        assert!(s.slines.is_empty(), "{n}: {:?}", s.slines);
    }
    assert_eq!(
        w.server("h1").expect("h1").sline_counters().p10_ignored,
        2,
        "seed {seed}"
    );
    w.trace_hash()
}

/// Directed messages: `X@services` from a client of every hub reaches the tree in the directed form; a plain
/// `PRIVMSG X` goes by numeric; a directed message to a user of a server without `+s` is refused (`401`).
fn directed_messages(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    let x = tree(&mut w);
    w.with_p10_peer(|p, now| p.add_user(Some(sn(LEAF_NUM)), &NewUser::plain("carol"), now));
    let mut conns = Vec::new();
    for (i, n) in NODES[1..].iter().enumerate() {
        conns.push(client(&mut w, n, &format!("user{i}")));
    }
    settle(&mut w, seed, "directed: linked");
    for (i, c) in conns.iter().enumerate() {
        send(&mut w, *c, &format!("PRIVMSG X@{SERVICES} :hello {i}"));
        send(&mut w, *c, &format!("PRIVMSG X :plain {i}"));
    }
    let lines = lines_after(&mut w, conns[0], &format!("PRIVMSG carol@{LEAF} :no"), 500);
    assert!(lines.iter().any(|l| l.contains(" 401 ")), "{lines:?}");
    w.run_for_ms(500);
    let msgs = w.p10_peer().expect("peer").messages();
    for i in 0..conns.len() {
        assert!(
            msgs.iter()
                .any(|(_, t, text)| *t == format!("X@{SERVICES}") && *text == format!("hello {i}")),
            "{msgs:?}"
        );
        assert!(
            msgs.iter()
                .any(|(_, t, text)| *t == x.to_string() && *text == format!("plain {i}")),
            "{msgs:?}"
        );
    }
    assert!(!msgs.iter().any(|(_, _, text)| text == "no"));
    settle(&mut w, seed, "directed messages");
    w.trace_hash()
}

/// A numeric a P10 server sends a mesh user unasked (ircu2 `do_numeric`): the gateway forwards it to the hub the user
/// is connected to, and only that user gets it, as `:<p10 server> <nnn> <nick> …` (a numeric below 100 as 1xx).
fn unsolicited_numerics(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let mut conns = Vec::new();
    for (i, n) in NODES[1..].iter().enumerate() {
        conns.push(client(&mut w, n, &format!("user{i}")));
    }
    settle(&mut w, seed, "unsolicited numerics: linked");
    for c in &conns {
        w.client_take_lines(*c);
    }
    let services = sn(SERVICES_NUM);
    w.with_p10_peer(|p, _| {
        let n = p.mirror.find_nick("user1").expect("user1 in the tree");
        p.send_raw(&format!("{services} 401 {n} nobody :No such nick"));
        p.send_raw(&format!("{services} 005 {n} CHANTYPES=& :are supported"));
    });
    w.run_for_ms(500);
    assert_eq!(
        w.client_take_lines(conns[1]),
        [
            format!(":{SERVICES} 401 user1 nobody :No such nick"),
            format!(":{SERVICES} 105 user1 CHANTYPES=& :are supported"),
        ]
    );
    for c in [conns[0], conns[2]] {
        assert!(w.client_take_lines(c).is_empty());
    }
    settle(&mut w, seed, "unsolicited numerics");
    w.trace_hash()
}

/// An operator `nick` on `node` (the `admin` block of [`oper_options`]) listening to `HACK(4)`, `HACK(2)` and the old
/// notices (nick collisions).
fn oper(w: &mut World, node: &str, nick: &str) -> ConnId {
    use ircu3_irc::snomask::{SNO_HACK2, SNO_HACK4, SNO_OLDSNO};
    let c = client(w, node, nick);
    let mask = SNO_HACK2 | SNO_HACK4 | SNO_OLDSNO;
    send(w, c, &format!("OPER admin secret\r\nMODE {nick} +s {mask}"));
    w.run_for_ms(200);
    let lines = w.client_take_lines(c);
    assert!(lines.iter().any(|l| l.contains(" 381 ")), "{lines:?}");
    c
}

fn oper_options() -> WorldOptions {
    WorldOptions {
        opers: vec![ircu3_irc::oper::OperBlock {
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

/// The server notices among `lines` (the text after `*** Notice -- `).
fn notice_texts(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| {
            l.split_once(" NOTICE * :*** Notice -- ")
                .map(|(_, t)| t.to_string())
        })
        .collect()
}

/// The gateway takes no clients, and the hubs reach the P10 side through it: operators on every hub see the notices
/// only the gateway can give (the `HACK(4)` of a services `OPMODE`, a nick collision, a protocol violation); a hub
/// operator's query of a P10 server goes over the link and its answer comes back; a P10 user's `WHOIS` of a hub's
/// client carries the idle time the client's own server gives.
fn gateway_and_hubs(seed: u64) -> [u8; 32] {
    let mut w = world_with(seed, "h1", oper_options());
    w.attach_p10_peer(peer());
    tree(&mut w);
    let carol = w.with_p10_peer(|p, now| {
        let carol = p.add_user(None, &NewUser::plain("carol"), now);
        p.join(carol, "#c", now);
        carol
    });
    settle(&mut w, seed, "gateway_and_hubs: linked");
    let refused = w.client_open("h1");
    w.run_for_ms(200);
    assert!(
        w.client_closed(refused).is_some(),
        "the gateway took a client"
    );
    let hubs = ["h2", "h3", "h4"];
    let opers: Vec<ConnId> = hubs
        .iter()
        .map(|n| oper(&mut w, n, &format!("op{n}")))
        .collect();
    settle(&mut w, seed, "gateway_and_hubs: opers");
    let svc = sn(SERVICES_NUM);
    w.with_p10_peer(|p, now| {
        p.opmode(Source::Server(svc), "#c", vec![flag('m', true)], now);
        // A burst line without its arguments does not parse: a protocol violation.
        p.send_raw(&format!("{} B", sn(HUB_NUM)));
    });
    // A P10 user crossing h3's new client zed on the link, younger and of another user@host: it loses.
    let zed = w.client_open("h3");
    let ts = now_s(&w) + 100;
    w.client_send(zed, b"NICK zed\r\nUSER zed 0 * :Real zed\r\n");
    wait_for_gateway_nick(&mut w, "zed");
    w.with_p10_peer(|p, now| {
        let mut u = NewUser::plain("zed");
        u.ts = Some(ts);
        p.add_user(None, &u, now);
    });
    settle(&mut w, seed, "gateway_and_hubs: notices");
    assert!(
        w.client_closed(zed).is_none(),
        "the older mesh client stays"
    );
    for (n, c) in hubs.iter().zip(&opers) {
        let notes = notice_texts(&w.client_take_lines(*c));
        for want in [
            "HACK(4): ".to_string(),
            "Nick collision on zed ".to_string(),
            format!("Protocol Violation from {HUB}: "),
        ] {
            assert!(
                notes.iter().any(|t| t.starts_with(&want)),
                "{n} misses {want:?}: {notes:?}"
            );
        }
        assert!(
            notes
                .iter()
                .any(|t| t.starts_with("HACK(4): ") && t.contains(" MODE #c +m")),
            "{n}: {notes:?}"
        );
    }
    // A hub operator's VERSION of a P10 server goes over the link from its numnick; the answer comes back.
    let op = opers[2];
    let num = w
        .p10_peer()
        .expect("peer")
        .user("oph4")
        .expect("oph4 on the tree");
    send(&mut w, op, &format!("VERSION {HUB}"));
    w.run_for_ms(500);
    let asked = format!("{num} V :{}", sn(HUB_NUM));
    assert!(
        w.p10_peer().expect("peer").received.contains(&asked),
        "{asked}"
    );
    w.with_p10_peer(|p, _| {
        p.send_raw(&format!(
            "{} 351 {num} u2.10.12.19 {HUB} :B30AeEFfIKMpSU",
            sn(HUB_NUM)
        ));
    });
    w.run_for_ms(500);
    let lines = w.client_take_lines(op);
    assert!(
        lines.iter().any(|l| l.contains(" 351 oph4 u2.10.12.19 ")),
        "{lines:?}"
    );
    // carol's WHOIS of zed: the gateway asks h3 for zed's idle time.
    let before = w.p10_peer().expect("peer").received.len();
    w.with_p10_peer(|p, _| p.send_raw(&format!("{carol} W {} :zed", sn(MESH_NUM))));
    w.run_for_ms(1_000);
    let answer: Vec<String> = w.p10_peer().expect("peer").received[before..]
        .iter()
        .filter(|l| l.contains(&format!(" {carol} zed")))
        .cloned()
        .collect();
    let mesh = sn(MESH_NUM);
    assert!(
        answer
            .iter()
            .any(|l| l.starts_with(&format!("{mesh} 317 {carol} zed "))),
        "{answer:?}"
    );
    assert_eq!(
        answer.last().map(String::as_str),
        Some(format!("{mesh} 318 {carol} zed :End of /WHOIS list.").as_str()),
        "{answer:?}"
    );
    settle(&mut w, seed, "gateway_and_hubs");
    w.trace_hash()
}

/// Nicks both sides draw from, so they collide.
const NICKS: [&str; 10] = [
    "ann", "ben", "cat", "dot", "eli", "fay", "gus", "hal", "ivy", "jo",
];
const CHANNELS: [&str; 3] = ["#a", "#b", "#c"];

fn pick<'a, T>(rng: &mut ChaCha8Rng, v: &'a [T]) -> Option<&'a T> {
    (!v.is_empty()).then(|| &v[rng.random_range(0..v.len())])
}

/// The P10 users of the tree.
fn p10_users(w: &World) -> Vec<ClientNumeric> {
    let m = &w.p10_peer().expect("peer").mirror;
    m.users
        .keys()
        .filter(|n| !m.is_ours(**n))
        .copied()
        .collect()
}

/// Members of `channel` on the tree.
fn tree_members(w: &World, channel: &str) -> Vec<ClientNumeric> {
    w.p10_peer()
        .expect("peer")
        .mirror
        .channel(channel)
        .map(|c| c.members.keys().copied().collect())
        .unwrap_or_default()
}

/// Nicks of the mesh as `node` sees them.
fn mesh_nicks(w: &World, node: &str) -> Vec<String> {
    w.node(node)
        .map(|n| n.state().users.values().map(|u| u.nick.clone()).collect())
        .unwrap_or_default()
}

/// One random operation on either side, or a fault.
#[allow(clippy::too_many_lines)]
fn random_op(w: &mut World, rng: &mut ChaCha8Rng, clients: &mut Vec<ConnId>, faults: &mut Faults) {
    let live: Vec<ConnId> = clients
        .iter()
        .copied()
        .filter(|c| {
            w.client_closed(*c).is_none() && w.client_node(*c).is_some_and(|n| w.is_alive(n))
        })
        .collect();
    let chan = *pick(rng, &CHANNELS).expect("channels");
    let nick = *pick(rng, &NICKS).expect("nicks");
    // The tree's users take the same nicks only in the hard and one-pool mixes (see `Mix`).
    let p10_nick = if faults.mix.one_pool() {
        nick.to_string()
    } else {
        format!("{nick}_p")
    };
    let r = rng.random_range(0..100);
    let svc = sn(SERVICES_NUM);
    match r {
        0..=7 => {
            if live.len() < 8 {
                let node = *pick(rng, &NODES).expect("nodes");
                // The gateway takes no clients.
                if w.server(node).is_some_and(|s| s.takes_clients()) {
                    let c = w.client_open(node);
                    w.client_send(
                        c,
                        format!("NICK {nick}\r\nUSER {nick} 0 * :Real\r\n").as_bytes(),
                    );
                    clients.push(c);
                }
            }
        }
        8..=36 => {
            let Some(&c) = pick(rng, &live) else {
                return;
            };
            let node = w.client_node(c).unwrap_or("h1").to_string();
            let target = pick(rng, &mesh_nicks(w, &node))
                .cloned()
                .unwrap_or_default();
            let line = match r {
                8..=11 => format!("NICK {nick}"),
                12..=19 => format!("JOIN {chan}"),
                20..=21 => format!("PART {chan}"),
                22..=25 => format!("MODE {chan} +o {target}"),
                26 => format!("MODE {chan} -o {target}"),
                27 => format!(
                    "MODE {chan} {}m",
                    if rng.random_bool(0.5) { '+' } else { '-' }
                ),
                28 => format!("MODE {chan} +k key{}", rng.random_range(0..3)),
                29 => format!("MODE {chan} -k x"),
                30 => format!(
                    "MODE {chan} {}b *!*@ban{}",
                    if rng.random_bool(0.7) { '+' } else { '-' },
                    rng.random_range(0..3)
                ),
                31..=32 => format!("KICK {chan} {target} :out"),
                33..=34 => format!("TOPIC {chan} :topic {}", rng.random_range(0..100)),
                35 => format!("PRIVMSG {chan} :hello"),
                _ => {
                    w.client_send(c, b"QUIT :bye\r\n");
                    return;
                }
            };
            send(w, c, &line);
        }
        37..=79 => {
            if !w.p10_peer().expect("peer").registered() {
                return;
            }
            let users = p10_users(w);
            let who = pick(rng, &users).copied();
            let members = tree_members(w, chan);
            let member = pick(rng, &members).copied();
            let older = rng.random_range(0..120);
            w.with_p10_peer(|p, now| match r {
                37..=44 => {
                    let server = [None, Some(sn(LEAF_NUM))][rng.random_range(0..2)];
                    let mut u = NewUser::plain(&p10_nick);
                    u.ts = Some(now - older);
                    if rng.random_bool(0.3) {
                        u.account = Some(p10_nick.clone());
                    }
                    p.add_user(server, &u, now);
                }
                45..=47 => {
                    if let Some(who) = who {
                        p.nick_change(who, &p10_nick, now);
                    }
                }
                48..=56 => {
                    if let Some(who) = who {
                        p.join(who, chan, now);
                    }
                }
                57..=58 => {
                    if let Some(who) = who {
                        p.part(who, chan, now);
                    }
                }
                59..=64 => {
                    if let (Some(who), Some(m)) = (who, member) {
                        let changes = match rng.random_range(0..5) {
                            0 => vec![op(m, true)],
                            1 => vec![op(m, false)],
                            2 => vec![flag('m', rng.random_bool(0.5))],
                            3 => vec![flag('t', true), op(m, true)],
                            _ => vec![ChanModeChange {
                                add: rng.random_bool(0.7),
                                mode: ChanMode::Ban(format!(
                                    "*!*@p10ban{}",
                                    rng.random_range(0..3)
                                )),
                            }],
                        };
                        p.mode(Source::User(who), chan, changes, now);
                    }
                }
                65..=66 => {
                    if let Some(m) = member {
                        p.opmode(
                            Source::Server(svc),
                            chan,
                            vec![op(m, rng.random_bool(0.6))],
                            now,
                        );
                    }
                }
                67..=69 => {
                    if let (Some(who), Some(m)) = (who, member) {
                        p.kick(Source::User(who), chan, m, "p10 kick", now);
                    }
                }
                70 => p.clearmode(Source::Server(svc), chan, "mtk", now),
                71..=72 => {
                    if let Some(who) = who {
                        p.topic(Source::User(who), chan, &format!("p10 topic {older}"), now);
                    }
                }
                73 => {
                    if let Some(who) = who {
                        p.quit(who, "p10 quit", now);
                    }
                }
                74..=75 => {
                    if let Some(x) = p.user("X") {
                        let ts = p.mirror.channel(chan).map_or(now, |c| c.ts);
                        let ts = [ts.saturating_sub(5), ts, ts + 5][rng.random_range(0..3)];
                        p.burst_channel(
                            svc,
                            chan,
                            ts,
                            modes("nt", None),
                            vec![opped(x)],
                            vec![],
                            now,
                        );
                    }
                }
                76 => {
                    let ours: Vec<ClientNumeric> = p
                        .mirror
                        .users
                        .keys()
                        .filter(|n| p.mirror.is_ours(**n))
                        .copied()
                        .collect();
                    if let Some(t) = ours.get(older as usize % ours.len().max(1)) {
                        p.kill(Source::Server(svc), *t, "services kill", now);
                    }
                }
                77 => {
                    if let (Some(who), Some(m)) = (who, member) {
                        p.privmsg(who, &m.to_string(), "hi", false);
                        p.privmsg(who, chan, "hi all", rng.random_bool(0.5));
                    }
                }
                _ => {
                    if let (Some(x), Some(m)) = (p.user("X"), member)
                        && p.mirror.is_ours(m)
                        && let Some(u) = p.mirror.users.get(&m)
                        && u.account.is_none()
                    {
                        let name = u.nick.clone();
                        let _ = x;
                        p.account(svc, m, &name, now);
                    }
                }
            });
        }
        80..=89 => faults.random(w, rng),
        _ => {}
    }
}

/// With `P10_TRACE` set, prints the faults of a random run with their times, to look into one seed:
/// `P10_TRACE=1 SIM_SEEDS=1 SIM_SEED_BASE=<seed> cargo test -p ircu3-sim --test p10 p10_random_link_run -- --nocapture`.
fn trace(w: &World, what: &str) {
    if std::env::var_os("P10_TRACE").is_some() {
        eprintln!("[{} ms] {what}", w.now().mono_ns / 1_000_000);
    }
}

/// The fault state of a random run.
#[derive(Default)]
struct Faults {
    split: bool,
    link_down: bool,
    dead: Option<String>,
    mix: Mix,
    /// Signed configs proposed by gateway moves.
    moves: u64,
    /// The rules version every node advertises, restarted ones too (`None`: the default).
    max_rules: Option<u16>,
}

/// What a random run draws besides operations, mesh splits, P10 link cuts and hot reloads of the border.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Mix {
    /// Separate nick pools for the two sides, no node crashes (the scenarios cover border crashes and collisions).
    #[default]
    Default,
    /// Both sides draw nicks from one pool, so bursts at a relink collide (IRCu's burst race, p10-border.md).
    OnePool,
    /// One nick pool and node crashes and restarts, the border's among them (`p10_random_link_run_hard`).
    Hard,
    /// The hard mix, plus signed configs moving the P10 link to a random node, during splits and crashes too
    /// (`p10_random_link_run_moves`).
    Moves,
}

impl Mix {
    fn one_pool(self) -> bool {
        self != Mix::Default
    }

    fn crashes(self) -> bool {
        matches!(self, Mix::Hard | Mix::Moves)
    }
}

impl Faults {
    fn random(&mut self, w: &mut World, rng: &mut ChaCha8Rng) {
        match rng.random_range(0..7) {
            0 if !self.split => {
                let mut nodes = NODES.to_vec();
                let a = nodes.remove(rng.random_range(0..nodes.len()));
                let side: Vec<String> = std::iter::once(a.to_string())
                    .chain(
                        nodes
                            .iter()
                            .filter(|_| rng.random_bool(0.3))
                            .map(|n| n.to_string()),
                    )
                    .collect();
                trace(w, &format!("partition {side:?}"));
                w.partition(&[side]);
                self.split = true;
            }
            1 if self.split => {
                trace(w, "heal");
                w.heal();
                self.split = false;
            }
            2 => {
                self.link_down = !self.link_down;
                trace(w, &format!("p10 link enabled={}", !self.link_down));
                w.p10_set_enabled(!self.link_down);
            }
            3 if self.mix.crashes() && self.dead.is_none() => {
                let n = *pick(rng, &NODES).expect("nodes");
                trace(w, &format!("kill {n}"));
                w.kill(n);
                self.dead = Some(n.to_string());
            }
            4 => self.revive(w),
            5 if w.is_alive("h1") => {
                trace(w, "hot reload of h1");
                w.handover("h1").expect("handover");
            }
            6 if self.mix == Mix::Moves => {
                let to = *pick(rng, &NODES).expect("nodes");
                let alive: Vec<&str> = NODES.iter().copied().filter(|n| w.is_alive(n)).collect();
                let Some(&origin) = pick(rng, &alive) else {
                    return;
                };
                self.moves += 1;
                trace(w, &format!("move the P10 link to {to} (at {origin})"));
                // On a side without a quorum the config applies nowhere; a later one has a higher version.
                submit_config(w, origin, 1 + self.moves, to, Vec::new(), None);
            }
            _ => {}
        }
    }

    fn revive(&mut self, w: &mut World) {
        if let Some(n) = self.dead.take() {
            let net = w
                .node_names()
                .iter()
                .find_map(|m| w.node(m).map(|n| n.network().clone()))
                .expect("a live node");
            trace(w, &format!("restart {n}"));
            w.restart(
                &n,
                with_rules(node_config(&n, id_of(&n), &net), self.max_rules),
            );
        }
    }

    fn end(&mut self, w: &mut World) {
        w.heal();
        self.split = false;
        w.p10_set_enabled(true);
        self.link_down = false;
        self.revive(w);
    }
}

/// A long run of random operations on both sides with mesh splits, P10 link cuts and node crashes (the border's
/// among them); every 25 steps that leave no fault in place, and after the final heal, the mesh and the tree must
/// settle to the same state.
fn random_link_run(seed: u64, steps: usize, mix: Mix) -> [u8; 32] {
    random_link_run_at(seed, steps, mix, None)
}

/// [`random_link_run`] with every node advertising `max_rules` (`None`: the default).
fn random_link_run_at(seed: u64, steps: usize, mix: Mix, max_rules: Option<u16>) -> [u8; 32] {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x5eed_0010);
    let mut w = world_full(seed, "h1", WorldOptions::default(), |c| {
        *c = with_rules(c.clone(), max_rules);
    });
    w.attach_p10_peer(peer());
    tree(&mut w);
    let mut clients = Vec::new();
    let mut faults = Faults {
        mix,
        max_rules,
        ..Faults::default()
    };
    for step in 1..=steps {
        random_op(&mut w, &mut rng, &mut clients, &mut faults);
        w.run_for_ms(rng.random_range(0..400));
        if step % 25 == 0 && !faults.split && !faults.link_down && faults.dead.is_none() {
            settle(&mut w, seed, &format!("random_link_run step {step}"));
        }
    }
    faults.end(&mut w);
    settle(&mut w, seed, "random_link_run");
    w.trace_hash()
}

/// A mesh client's `WHOIS <nick> <nick>` of a P10 user asks the user's own server (ircu2 `m_whois.c` 399
/// `hunt_server_cmd`): the border sends `W <server> :<nick>` from the asker's numnick, and that server's numerics,
/// its `317` among them, come back to the asker on its own member.
fn remote_whois_of_p10_user(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let bob = client(&mut w, "h2", "bob");
    w.with_p10_peer(|p, now| {
        p.add_user(Some(sn(LEAF_NUM)), &NewUser::plain("carol"), now);
    });
    settle(&mut w, seed, "remote_whois_of_p10_user: linked");
    let before = w.p10_peer().expect("peer").received.len();
    let lines = lines_after(&mut w, bob, "WHOIS carol carol", 1_000);
    let peer = w.p10_peer().expect("peer");
    let bob_n = peer.user("bob").expect("bob on the tree");
    let asked = format!("{bob_n} W {} :carol", sn(LEAF_NUM));
    assert!(
        peer.received[before..].contains(&asked),
        "seed {seed}: {asked} not sent: {:?}; bob got {lines:?}",
        &peer.received[before..]
    );
    for code in ["311", "312", "317", "318"] {
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with(&format!(":{LEAF} {code} bob carol "))),
            "seed {seed}: no {code}: {lines:?}"
        );
    }
    settle(&mut w, seed, "remote_whois_of_p10_user");
    w.trace_hash()
}

#[test]
fn p10_remote_whois_of_p10_user() {
    remote_whois_of_p10_user(28);
}

/// A mesh operator on a member other than the gateway asks P10 servers for `STATS` by name, by a mask (ircu2's
/// `hunt_server_cmd` takes the first server `find_match_server` matches, the peer's servers included), and by one of
/// their users' nicks: the border sends `R <query> <server>` from the asker's numnick to the server named, and the
/// server's numerics and `219` come back to the asker on its own member. A mask nothing matches is `402`.
fn remote_stats_of_p10_servers(seed: u64) -> [u8; 32] {
    let mut w = world_with(seed, "h1", oper_options());
    w.attach_p10_peer(peer());
    tree(&mut w);
    w.with_p10_peer(|p, now| {
        p.add_user(Some(sn(LEAF_NUM)), &NewUser::plain("carol"), now);
    });
    settle(&mut w, seed, "remote_stats_of_p10_servers: linked");
    let op = oper(&mut w, "h2", "oph2");
    settle(&mut w, seed, "remote_stats_of_p10_servers: oper");
    let num = w
        .p10_peer()
        .expect("peer")
        .user("oph2")
        .expect("oph2 on the tree");
    for (to, query, server, num_of) in [
        (HUB, "u", HUB, HUB_NUM),
        ("leaf.p10.*", "u", LEAF, LEAF_NUM),
        ("*.p10.test", "l", HUB, HUB_NUM),
        ("carol", "u", LEAF, LEAF_NUM),
    ] {
        let before = w.p10_peer().expect("peer").received.len();
        let lines = lines_after(&mut w, op, &format!("STATS {query} {to}"), 1_000);
        let peer = w.p10_peer().expect("peer");
        let asked = format!("{num} R {query} :{}", sn(num_of));
        assert!(
            peer.received[before..].contains(&asked),
            "seed {seed}: STATS {query} {to}: {asked} not sent: {:?}; oph2 got {lines:?}",
            &peer.received[before..]
        );
        if query == "u" {
            assert!(
                lines
                    .iter()
                    .any(|l| l.starts_with(&format!(":{server} 242 oph2 :Server Up "))),
                "seed {seed}: STATS {query} {to}: {lines:?}"
            );
        }
        assert!(
            lines
                .iter()
                .any(|l| *l == format!(":{server} 219 oph2 {query} :End of /STATS report")),
            "seed {seed}: STATS {query} {to}: {lines:?}"
        );
    }
    let lines = lines_after(&mut w, op, "STATS u nowhere.*", 1_000);
    assert!(
        lines.iter().any(|l| l.contains(" 402 oph2 nowhere.* ")),
        "seed {seed}: {lines:?}"
    );
    // `STATS V` on the member lists the P10 tree behind the border with ircu2's columns: the leaf behind the hub,
    // one hop further, the services server flagged `S`, each with its numeric in both forms and `P10`.
    let lines = lines_after(&mut w, op, "STATS V", 1_000);
    let row = |name: &str| {
        lines
            .iter()
            .find(|l| l.contains(&format!(" 236 oph2 {name} ")))
            .cloned()
            .unwrap_or_default()
    };
    let (hub, leaf, services) = (row(HUB), row(LEAF), row(SERVICES));
    assert!(
        leaf.contains(&format!(" {LEAF} {HUB} "))
            && leaf.contains(&format!(" {} 3 ", sn(LEAF_NUM))),
        "seed {seed}: {lines:?}"
    );
    assert!(
        hub.contains(&format!(" {} 1 ", sn(HUB_NUM))) && hub.contains(" P10 "),
        "seed {seed}: {lines:?}"
    );
    let hops = |row: &str| row.split(' ').nth(6).and_then(|h| h.parse::<u32>().ok());
    assert_eq!(
        hops(&leaf),
        hops(&hub).map(|h| h + 1),
        "seed {seed}: {lines:?}"
    );
    let flags = |row: &str| row.split(' ').nth(5).unwrap_or_default().to_string();
    assert_eq!(&flags(&services)[3..4], "S", "seed {seed}: {lines:?}");
    settle(&mut w, seed, "remote_stats_of_p10_servers");
    w.trace_hash()
}

#[test]
fn p10_remote_stats_of_p10_servers() {
    remote_stats_of_p10_servers(29);
}

#[test]
fn p10_burst_both_ways() {
    burst_both_ways(1);
}

#[test]
fn p10_ts_wars_at_link() {
    ts_wars_at_link(2);
}

#[test]
fn p10_ts_wars_steady() {
    ts_wars_steady(3);
}

#[test]
fn p10_net_rider() {
    net_rider(4);
}

#[test]
fn p10_nick_collisions() {
    nick_collisions(5);
}

#[test]
fn p10_mesh_nick_collision_reaches_the_tree() {
    mesh_nick_collision_reaches_the_tree(21);
}

#[test]
fn p10_voided_topic_restored_on_the_tree() {
    voided_topic_restored_on_the_tree(23);
}

#[test]
fn p10_heal_nick_collision_reaches_the_tree() {
    heal_nick_collision_reaches_the_tree(22);
}

#[test]
fn p10_collision_undone_by_a_late_quit() {
    collision_undone_by_a_late_quit(16);
}

#[test]
fn p10_split_and_heal() {
    split_and_heal(6);
}

#[test]
fn p10_heal_lowers_the_tree_ts_with_a_mode() {
    for_each_seed(seed_range_capped(4), |seed| {
        heal_lowers_the_tree_ts_with_a_mode(seed);
    });
}

#[test]
fn p10_mode_ts_reaches_the_next_gateway_without_a_wipe() {
    for_each_seed(seed_range_capped(4), |seed| {
        mode_ts_reaches_the_next_gateway_without_a_wipe(seed);
    });
}

#[test]
fn p10_border_restart_and_crash() {
    border_restart_and_crash(7);
}

#[test]
fn p10_isolated_border_closes_its_link() {
    isolated_border(8);
}

#[test]
fn p10_move_during_hub_split_waits_for_the_heal() {
    move_during_hub_split(14);
}

#[test]
fn p10_move_from_a_crashed_border() {
    move_from_crashed_border(15);
}

#[test]
fn p10_move_while_a_hub_leaves_without_it() {
    move_while_a_hub_leaves_without_it(18);
}

#[test]
fn p10_config_moves_border() {
    config_moves_border(9);
}

#[test]
fn p10_lifted_fence_survives_a_split() {
    lifted_fence_survives_a_split(19);
}

#[test]
fn p10_gnuworld_flows() {
    gnuworld_flows(10);
}

#[test]
fn p10_uworld_mode_without_ts() {
    uworld_mode_without_ts(24);
}

#[test]
fn p10_uworld_minus_b_takes_covered_bans() {
    uworld_minus_b_takes_covered_bans(24);
}

#[test]
fn p10_uworld_mode_coalesced() {
    uworld_mode_coalesced(24);
}

#[test]
fn p10_in_order_coalesced() {
    in_order_coalesced(25, 0);
}

#[test]
fn p10_in_order_coalesced_large() {
    in_order_coalesced(26, 1_500);
}

#[test]
fn p10_gnuworld_invites() {
    gnuworld_invites(22);
}

#[test]
fn p10_gnuworld_invite_checks() {
    gnuworld_invite_checks(23);
}

#[test]
fn p10_mesh_invites_p10_user() {
    mesh_invites_p10_user(31);
}

#[test]
fn p10_directed_messages() {
    directed_messages(11);
}

#[test]
fn p10_unsolicited_numerics() {
    unsolicited_numerics(17);
}

#[test]
fn p10_gateway_and_hubs() {
    gateway_and_hubs(12);
}

#[test]
fn p10_checks_refuse_and_accept() {
    checks_refuse_and_accept(12);
}

#[test]
fn p10_checks_peer_gone() {
    checks_peer_gone(13);
}

#[test]
fn p10_sasl_relay() {
    sasl_relay_flows(15);
}

#[test]
fn p10_sline_is_ignored() {
    p10_slines_ignored(14);
}

/// SILENCE across the border: a mesh user's list reaches the tree in full, change by change (and with the net burst
/// of a new link); a tree user's broadcast updates (removals and exceptions, `forward_silences`,
/// `ircd/m_silence.c` 203-244) reach the mesh, its positive silences stay on its server.
fn silence_both_ways(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let alice = client(&mut w, "h2", "alice");
    let dan = w.with_p10_peer(|p, now| p.add_user(None, &NewUser::plain("dan"), now));
    settle(&mut w, seed, "silence: linked");
    send(&mut w, alice, "SILENCE +*!*@a.example");
    send(&mut w, alice, "SILENCE +~*!*@friend.example");
    w.with_p10_peer(|p, now| p.silence(dan, "+*!*@b.example,+~*!*@c.example", now));
    settle(&mut w, seed, "silence: added");
    let peer_list = |w: &World, nick: &str| {
        let p = w.p10_peer().expect("peer");
        let n = p.mirror.find_nick(nick).expect("known");
        p.mirror.users[&n].silence.clone()
    };
    let mesh_list = |w: &World, nick: &str| {
        let s = w.node("h3").expect("h3").state();
        s.users
            .values()
            .find(|u| u.nick == nick)
            .map(|u| u.silence.clone())
            .expect("user")
    };
    assert_eq!(
        peer_list(&w, "alice"),
        ["*!*@a.example", "~*!*@friend.example"],
        "seed {seed}"
    );
    assert_eq!(mesh_list(&w, "dan"), ["~*!*@c.example"], "seed {seed}");
    send(&mut w, alice, "SILENCE +*!*@*.example");
    w.with_p10_peer(|p, now| p.silence(dan, "-*!*@b.example", now));
    settle(&mut w, seed, "silence: covered and removed");
    // The covering ban takes the ban it covers; an exception is never covered by a ban.
    let want = ["~*!*@friend.example", "*!*@*.example"];
    assert_eq!(peer_list(&w, "alice"), want, "seed {seed}");
    // A new link: the list goes with the net burst.
    w.p10_set_enabled(false);
    w.run_for_ms(2_000);
    w.p10_set_enabled(true);
    settle(&mut w, seed, "silence: relinked");
    assert_eq!(peer_list(&w, "alice"), want, "seed {seed}");
    w.trace_hash()
}

/// A tree user's `MODE` and `KICK` cross the mesh's deop of that user: the tree applied both (its user was still an
/// operator there) and relayed them; the mesh refuses them, and the border bounces them as ircu2's receiving server
/// does (`ms_mode`, `ircd/m_mode.c` 232-242: the change reversed; `ms_kick`, `ircd/m_kick.c` 236-260: the victim
/// joins again with its op). Before, the mirror refused them like the mesh, nothing went back, and the tree kept
/// `+m` and the kick.
fn crossing_deop_bounces(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let alice = client(&mut w, "h2", "alice");
    send(&mut w, alice, "JOIN #c");
    let dan = w.with_p10_peer(|p, now| p.add_user(None, &NewUser::plain("dan"), now));
    settle(&mut w, seed, "crossing deop: linked");
    w.with_p10_peer(|p, now| p.join(dan, "#c", now));
    settle(&mut w, seed, "crossing deop: dan joined");
    send(&mut w, alice, "MODE #c +o dan");
    settle(&mut w, seed, "crossing deop: dan opped");
    w.set_p10_lag(2_000);
    send(&mut w, alice, "MODE #c -o dan");
    w.run_for_ms(100);
    let alice_n = w
        .p10_peer()
        .and_then(|p| p.mirror.find_nick("alice"))
        .expect("alice");
    w.with_p10_peer(|p, now| {
        p.mode(Source::User(dan), "#c", vec![flag('m', true)], now);
        p.kick(Source::User(dan), "#c", alice_n, "crossed", now);
    });
    w.set_p10_lag(0);
    settle(&mut w, seed, "crossing deop: bounced");
    let c = chan(&w, "h3", "#c").expect("#c");
    assert!(!c.modes.moderated, "seed {seed}");
    let members: Vec<String> = c
        .members
        .iter()
        .filter(|(_, m)| m.op)
        .filter_map(|(s, _)| {
            w.node("h3")
                .and_then(|n| n.state().users.get(s))
                .map(|u| u.nick.clone())
        })
        .collect();
    assert_eq!(members, ["alice"], "seed {seed}: the ops");
    w.trace_hash()
}

#[test]
fn p10_crossing_deop_bounces() {
    crossing_deop_bounces(17);
}

#[test]
fn p10_silence_both_ways() {
    silence_both_ways(16);
}

/// The P10 link comes back while a mesh split heals: the border's new link batches follow the cut of its side's
/// state in the `Merge` and must survive it (found by the random run).
fn relink_during_heal(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let bob = client(&mut w, "h3", "bob");
    w.with_p10_peer(|p, now| {
        let carol = p.add_user(None, &NewUser::plain("carol"), now);
        p.join(carol, "#c", now);
    });
    send(&mut w, bob, "JOIN #c");
    settle(&mut w, seed, "relink_during_heal: linked");
    w.p10_set_enabled(false);
    w.partition(&[
        vec!["h1".into(), "h2".into()],
        vec!["h3".into(), "h4".into()],
    ]);
    w.run_for_ms(10_000);
    w.heal();
    w.p10_set_enabled(true);
    w.run_for_ms(1_100);
    settle(&mut w, seed, "relink_during_heal");
    w.trace_hash()
}

#[test]
fn p10_relink_during_heal() {
    relink_during_heal(12);
}

/// A server named like the gateway member's client-visible
/// name (the other members' names are the mesh's own P10 servers, which the tree holds) is squit toward the link, a
/// user with an unusable ident is killed toward the link. Bans ("Ban list
/// limits"): a burst of 150 bans, past IRCu's `MAXBANS` which limits no server, is kept whole on every node and in the
/// peer's mirror; a channel bursted with more than the mesh's ceiling holds `LIST_CEILING` on both sides, and a
/// further `MODE +b` from the tree is refused on every node and in the mirror alike. Every node and the peer agree.
fn hostile_tree(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    let x = tree(&mut w);
    settle(&mut w, seed, "hostile_tree: linked");
    let bans: Vec<String> = (0..150).map(|i| format!("*!*@{i}.ban.p10.test")).collect();
    let many: Vec<String> = (0..1100)
        .map(|i| format!("*!*@{i}.full.p10.test"))
        .collect();
    w.with_p10_peer(|p, now| {
        p.add_server("H1.simnet", 7, None, false, now);
        let mut bad = NewUser::plain("bad");
        bad.ident = "b@d".into();
        p.add_user(None, &bad, now);
        p.burst_channel(
            sn(SERVICES_NUM),
            "#bans",
            now - 100,
            modes("n", None),
            vec![opped(x)],
            bans.clone(),
            now,
        );
        p.burst_channel(
            sn(SERVICES_NUM),
            "#full",
            now - 100,
            modes("n", None),
            vec![opped(x)],
            many.clone(),
            now,
        );
    });
    settle(&mut w, seed, "hostile_tree");
    w.with_p10_peer(|p, now| {
        p.mode(
            Source::User(x),
            "#full",
            vec![ChanModeChange {
                add: true,
                mode: ChanMode::Ban("*!*@one.more.p10.test".into()),
            }],
            now,
        );
    });
    settle(&mut w, seed, "hostile_tree: past the ceiling");
    for n in NODES {
        let s = w.node(n).expect("alive").state();
        assert!(
            !s.p10
                .servers
                .values()
                .any(|v| v.name.eq_ignore_ascii_case("h1.simnet")),
            "{n}"
        );
        assert!(!s.nicks.contains_key("bad"), "{n}");
        assert_eq!(s.channels["#bans"].bans.len(), 150, "{n}");
        let full = &s.channels["#full"].bans;
        assert_eq!(full.len(), rules::LIST_CEILING, "{n}");
        assert!(!full.contains_key("*!*@one.more.p10.test"), "{n}");
    }
    let peer = w.p10_peer().expect("peer");
    let mirror = |c: &str| peer.mirror.channel(c).map(|c| c.bans.len());
    assert_eq!(mirror("#bans"), Some(150));
    assert_eq!(mirror("#full"), Some(rules::LIST_CEILING));
    assert!(peer.user("bad").is_none());
    assert!(peer.violations.is_empty(), "{:?}", peer.violations);
    w.trace_hash()
}

#[test]
fn p10_hostile_tree() {
    hostile_tree(13);
}

/// Every seed of `seed_range_capped(20)` (`SIM_SEEDS`, `SIM_SEED_BASE`), reporting every failing seed.
fn random_link_runs(mix: Mix) {
    let mut failed = Vec::new();
    for seed in seed_range_capped(20) {
        let r = std::panic::catch_unwind(|| random_link_run(seed, 150, mix));
        if let Err(e) = r {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            let first = msg.lines().take(4).collect::<Vec<_>>().join(" | ");
            failed.push(format!("seed={seed}: {first}"));
        }
    }
    assert!(
        failed.is_empty(),
        "{} failing seeds:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// Random operations on both sides with mesh splits, P10 link cuts and hot reloads of the border; `SIM_SEEDS` seeds
/// (default 20).
#[test]
fn p10_random_link_run() {
    random_link_runs(Mix::Default);
}

/// The hard mix with gateway moves: signed configs move the P10 link to a random node at random moments (during
/// splits and crashes too); the one-link oracle holds throughout.
#[test]
fn p10_random_link_run_moves() {
    random_link_runs(Mix::Moves);
}

/// The hard mix: one nick pool, node crashes and restarts (the border's among them). Random node crashes and restarts
/// exercise the border's rebuild paths.
#[test]
fn p10_random_link_run_hard() {
    random_link_runs(Mix::Hard);
}

/// Two servers heal with each other while the rest of the mesh heals apart, then both join the rest's branch by
/// snapshot from outside its side, so no server is left on the branch of their own heal. That heal is the older of
/// the two Merges, and it beat every growth checkpoint that would take them in: the border's events stayed foreign
/// and the tree held servers the mesh never saw. The leader's checkpoint covers such a Merge, so it no longer
/// conflicts with it (`cover_left_merges`). The released rules, and the rules version after them; then two moves
/// runs where a restarted gateway's late heal with one other server, stamped below the leader's growth checkpoint,
/// beat every later checkpoint the same way.
#[test]
fn p10_random_link_run_left_merge() {
    for max_rules in [None, Some(rules::UNRELEASED_MAX_RULES)] {
        random_link_run_at(1_798_171_220, 150, Mix::Hard, max_rules);
    }
    for seed in [1_798_169_750, 1_798_173_537] {
        random_link_run(seed, 150, Mix::Moves);
    }
}

/// A server whose own heal lost to a rival heal rejoins by snapshot. Its provider had folded the rival before the
/// server's heal reached it (late there, so the folded one stays effective); the snapshot holds both Merges but not
/// which one came late, and the joining server made the folded Merge lose and refused the snapshot as a base
/// conflict. It must load the snapshot (no `snapshot_mismatches`) and converge.
#[test]
fn p10_snapshot_join_keeps_a_folded_merge_against_a_late_rival() {
    random_link_run(764, 150, Mix::Moves);
}

/// The seeds of the hard, one-pool and moves mixes that failed before each fix of p10-border.md,
/// and later fixes, run whatever `SIM_SEEDS` says (each failed at 73891e1 or once the fixes before it let the run get
/// that far).
#[test]
fn p10_random_link_run_regressions() {
    let cases: [(u64, Mix, &str); 36] = [
        (
            233,
            Mix::Hard,
            "snapshot judged for the old incarnation's branch: snapshot_mismatches",
        ),
        (
            350,
            Mix::Hard,
            "snapshot loaded without its own server first: BelowBase",
        ),
        (
            94,
            Mix::Hard,
            "outsider stuck on a stale branch: no convergence",
        ),
        (
            534,
            Mix::Hard,
            "dead incarnation never excluded again after a Merge: W stuck",
        ),
        (
            711,
            Mix::Hard,
            "dead incarnation's tail on one side only: no convergence",
        ),
        (
            999,
            Mix::Hard,
            "dead incarnation's tail on one side only: no convergence",
        ),
        (
            916,
            Mix::Hard,
            "Readmit across branches, folded fence counted missing: no heal",
        ),
        (
            411,
            Mix::Hard,
            "snapshot-joined node adopted instead of rebuilding",
        ),
        (
            502,
            Mix::Hard,
            "frontier vouched for a held-back tail; stale side named the border",
        ),
        (
            1250,
            Mix::Hard,
            "Merge with the border's side older than its batches: P10 user kept",
        ),
        (
            1759,
            Mix::Hard,
            "the leader's wait on a stale side's servers: no convergence",
        ),
        (
            3872,
            Mix::Hard,
            "join target kept a crashed ready peer's undelivered events: Joining for good",
        ),
        (
            9321,
            Mix::Hard,
            "joined on a grace genesis, Ready on it for good; mutual side claims merged: no convergence",
        ),
        (
            6193,
            Mix::Hard,
            "dead incarnation's event placed after a folded Merge: BelowBase, adoption",
        ),
        (
            7108,
            Mix::Hard,
            "dead incarnation's Partition placed after a folded Merge: BelowBase, adoption",
        ),
        (
            170,
            Mix::OnePool,
            "IRCu's burst race: channel timestamps apart",
        ),
        (
            202,
            Mix::OnePool,
            "the hub's own collision passed on: a tree user lost in the mesh",
        ),
        (
            8520,
            Mix::Hard,
            "mutual side claims merged: a quit P10 user back; a cut below its branch's fence",
        ),
        (
            9362,
            Mix::Hard,
            "P10 kick by a kicker a Merge removed refused: P10 user kept in a channel",
        ),
        (
            204,
            Mix::Hard,
            "a node joined on the network's history sent back to join a peer's branch: P10 oracle",
        ),
        (
            3160,
            Mix::Hard,
            "two nodes sent back to join each other's branch, outside its side: no convergence",
        ),
        (
            1918,
            Mix::Hard,
            "own server's dead incarnation's tail, foreign everywhere, never fetched: no convergence",
        ),
        (
            9056,
            Mix::Hard,
            "joining node asked a peer for history pruned after its Hello: stuck Joining",
        ),
        (
            2122,
            Mix::Hard,
            "a joining node's link closed over a dead tail it knew pruned: joined short, adoption",
        ),
        (
            7549,
            Mix::Hard,
            "own server's dead tail fetched within the branch, below the base: adoption",
        ),
        (
            6810,
            Mix::Hard,
            "tail held back after a stale Partition: BelowBase, adoption",
        ),
        (
            132,
            Mix::OnePool,
            "JOIN crossed the channel's destruction on the peer: modes apart",
        ),
        (
            1007,
            Mix::Moves,
            "snapshot join refused every snapshot as a config rollback: stuck Joining, no convergence",
        ),
        (
            1262,
            Mix::Moves,
            "snapshot join refused a snapshot as a config rollback: snapshot_mismatches",
        ),
        (
            739,
            Mix::Hard,
            "P10 user killed toward the tree took its nick after a late QUIT re-applied its batch: P10 oracle",
        ),
        (
            1230,
            Mix::Hard,
            "restarted node on its old incarnation's branch counted foreign events in its join target: no heal",
        ),
        (
            604,
            Mix::Moves,
            "move away from a cut-off gateway not fenced while a hub of the side left without it: two P10 links",
        ),
        (
            764,
            Mix::Moves,
            "snapshot join made a folded Merge lose to a rival the provider got late: snapshot_mismatches",
        ),
        (
            1798169274,
            Mix::Moves,
            "new gateway opened right after a snapshot took it off the old gateway's branch, whose lease its \
             echoes still held: two P10 links",
        ),
        (
            1798176534,
            Mix::Moves,
            "restarted node joined from a provider that judged a held Partition as its own provider did: \
             snapshot_mismatches",
        ),
        (
            1798166018,
            Mix::Moves,
            "old gateway's frontier past the move but below the Merge that took the move in, whose side states it \
             lacked: two P10 links",
        ),
    ];
    let mut failed = Vec::new();
    for (seed, mix, what) in cases {
        if std::panic::catch_unwind(|| random_link_run(seed, 150, mix)).is_err() {
            failed.push(format!("seed {seed} ({what})"));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Same seed, same trace: every scenario and a random run, twice.
#[test]
fn the_scenarios_are_deterministic() {
    type Scenario = fn(u64) -> [u8; 32];
    let scenarios: [(&str, Scenario); 37] = [
        ("burst_both_ways", burst_both_ways),
        (
            "heal_lowers_the_tree_ts_with_a_mode",
            heal_lowers_the_tree_ts_with_a_mode,
        ),
        (
            "mode_ts_reaches_the_next_gateway_without_a_wipe",
            mode_ts_reaches_the_next_gateway_without_a_wipe,
        ),
        ("ts_wars_at_link", ts_wars_at_link),
        ("ts_wars_steady", ts_wars_steady),
        ("net_rider", net_rider),
        ("nick_collisions", nick_collisions),
        (
            "mesh_nick_collision_reaches_the_tree",
            mesh_nick_collision_reaches_the_tree,
        ),
        (
            "heal_nick_collision_reaches_the_tree",
            heal_nick_collision_reaches_the_tree,
        ),
        (
            "voided_topic_restored_on_the_tree",
            voided_topic_restored_on_the_tree,
        ),
        (
            "collision_undone_by_a_late_quit",
            collision_undone_by_a_late_quit,
        ),
        ("split_and_heal", split_and_heal),
        ("border_restart_and_crash", border_restart_and_crash),
        ("isolated_border", isolated_border),
        ("move_during_hub_split", move_during_hub_split),
        ("move_from_crashed_border", move_from_crashed_border),
        (
            "move_while_a_hub_leaves_without_it",
            move_while_a_hub_leaves_without_it,
        ),
        ("config_moves_border", config_moves_border),
        ("gnuworld_flows", gnuworld_flows),
        ("uworld_mode_without_ts", uworld_mode_without_ts),
        (
            "uworld_minus_b_takes_covered_bans",
            uworld_minus_b_takes_covered_bans,
        ),
        ("in_order_coalesced", |seed| in_order_coalesced(seed, 0)),
        ("gnuworld_invites", gnuworld_invites),
        ("gnuworld_invite_checks", gnuworld_invite_checks),
        ("mesh_invites_p10_user", mesh_invites_p10_user),
        ("directed_messages", directed_messages),
        ("unsolicited_numerics", unsolicited_numerics),
        ("gateway_and_hubs", gateway_and_hubs),
        ("checks_refuse_and_accept", checks_refuse_and_accept),
        ("checks_peer_gone", checks_peer_gone),
        ("p10_slines_ignored", p10_slines_ignored),
        ("sasl_relay_flows", sasl_relay_flows),
        ("flat_tree", flat_tree),
        ("handoff_keeps_numnicks", handoff_keeps_numnicks),
        ("two_stage_split", two_stage_split),
        ("service_burst_joins", service_burst_joins),
        (
            "service_burst_join_net_riders",
            service_burst_join_net_riders,
        ),
    ];
    for (name, f) in scenarios {
        assert_eq!(f(21), f(21), "{name}");
    }
    assert_eq!(
        random_link_run(3, 80, Mix::Hard),
        random_link_run(3, 80, Mix::Hard),
        "random_link_run"
    );
}

// ---- The flat tree (p10-border.md "Presentation to P10") ----

/// The numeric of member `node`'s P10 server: the gateway's numeric plus the member id.
fn member_numeric(node: &str) -> ServerNumeric {
    sn(MESH_NUM + u16::try_from(id_of(node)).expect("id"))
}

/// The numeric of the virtual Hydra server.
fn hydra_numeric() -> ServerNumeric {
    sn(MESH_NUM + ircu3_core::p10::HYDRA_SERVER_OFFSET)
}

/// The lines the border sent the tree since `mark`.
fn received_since(w: &World, mark: usize) -> Vec<String> {
    w.p10_peer().expect("peer").received[mark..].to_vec()
}

/// Injects `op` at `node` and returns the created event (panics on a refusal).
fn inject(w: &mut World, node: &str, op: InjectOp) -> ircu3_core::event::Event {
    let req = w.inject(node, op.clone()).expect("node exists");
    w.run_for_ms(500);
    w.outputs_for(req)
        .iter()
        .find_map(|o| match o {
            Output::Created { event, .. } => Some(event.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{op:?} at {node}: {:?}", w.outputs_for(req)))
}

/// A Hydra session `hydra` (account `acct`) whose primary is on `owner`, with an acked standby on `on` (returned).
fn hydra_session(w: &mut World, session: SessionId, owner: &str, on: &str) -> AttachId {
    const IP: &str = "192.0.2.77";
    inject(
        w,
        owner,
        InjectOp::Register {
            session,
            nick: "hydra".into(),
            ident: "h".into(),
            host: "h.example".into(),
            realname: "Hydra".into(),
            account: Some("acct".into()),
            invisible: false,
        },
    );
    inject(
        w,
        owner,
        InjectOp::HydraEnable {
            session,
            token_hash: [1; 32],
            ip: IP.into(),
        },
    );
    let e = inject(
        w,
        on,
        InjectOp::HydraAttach {
            session,
            account: "acct".into(),
            ip: IP.into(),
        },
    );
    let Payload::HydraAttach { attach, .. } = e.payload else {
        panic!("{e:?}");
    };
    inject(w, owner, InjectOp::HydraAck { session, attach });
    attach
}

/// P10 sees one server per member that carries users, directly behind the mesh's (no nesting), at the gateway's
/// numeric plus the member id, and the Hydra server; every user on its member's server and the Hydra session on the
/// Hydra server. A promotion of the Hydra session to a standby on another member is invisible to P10: same numnick,
/// no `QUIT`, no `NICK`.
fn flat_tree(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    client(&mut w, "h2", "alice");
    client(&mut w, "h3", "bob");
    let session = SessionId(0x4_7d4a);
    let standby = hydra_session(&mut w, session, "h3", "h4");
    settle(&mut w, seed, "flat_tree: linked");
    let peer = w.p10_peer().expect("peer");
    let ours: Vec<(ServerNumeric, Option<ServerNumeric>, u32)> = peer
        .mirror
        .ours
        .iter()
        .map(|(n, s)| (*n, s.uplink, s.hops))
        .collect();
    let mesh = Some(sn(MESH_NUM));
    assert_eq!(
        ours,
        vec![
            (member_numeric("h2"), mesh, 2),
            (member_numeric("h3"), mesh, 2),
            (member_numeric("h4"), mesh, 2),
            (hydra_numeric(), mesh, 2),
        ],
        "seed {seed}: h1, the gateway, is the mesh's server itself"
    );
    assert_eq!(
        peer.mirror.ours[&hydra_numeric()].name,
        format!("hydra.{MESH}")
    );
    assert_eq!(
        peer.user("alice").map(|n| n.server),
        Some(member_numeric("h2"))
    );
    assert_eq!(
        peer.user("bob").map(|n| n.server),
        Some(member_numeric("h3"))
    );
    let hydra = peer.user("hydra").expect("the Hydra session on the tree");
    assert_eq!(hydra.server, hydra_numeric());
    let mark = peer.received.len();
    inject(
        &mut w,
        "h3",
        InjectOp::HydraPromote {
            session,
            to: standby,
            keep_old: true,
        },
    );
    assert_eq!(
        w.node("h1").expect("alive").state().users[&session]
            .owner
            .server,
        ServerId(id_of("h4")),
        "seed {seed}: promoted"
    );
    settle(&mut w, seed, "flat_tree: promoted");
    assert_eq!(w.p10_peer().expect("peer").user("hydra"), Some(hydra));
    let hn = hydra.to_string();
    let seen: Vec<String> = received_since(&w, mark)
        .into_iter()
        .filter(|l| l.starts_with(&hn) || l.contains(&format!(" {hn} ")))
        .collect();
    assert!(
        seen.is_empty(),
        "seed {seed}: the promotion showed on P10: {seen:?}"
    );
    w.trace_hash()
}

#[test]
fn p10_flat_tree() {
    flat_tree(21);
}

/// A gateway handoff renumbers nobody: the new gateway introduces every user of a member that is no gateway under
/// the numnick the old one used (the numnicks are replicated), the Hydra session included. The new link's bursts end
/// both ways: the tree has no server bursting or awaiting an ack.
fn handoff_keeps_numnicks(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let alice = client(&mut w, "h3", "alice");
    let bob = client(&mut w, "h4", "bob");
    send(&mut w, alice, "JOIN #c");
    send(&mut w, bob, "JOIN #c");
    hydra_session(&mut w, SessionId(0x4_7d4b), "h3", "h4");
    settle(&mut w, seed, "handoff_keeps_numnicks: linked");
    let numnicks = |w: &World| -> Vec<Option<ClientNumeric>> {
        let peer = w.p10_peer().expect("peer");
        ["alice", "bob", "hydra"]
            .iter()
            .map(|n| peer.user(n))
            .collect()
    };
    let before = numnicks(&w);
    assert!(
        before.iter().all(Option::is_some),
        "seed {seed}: {before:?}"
    );
    propose(&mut w, 2, "h2");
    settle(&mut w, seed, "handoff_keeps_numnicks: moved to h2");
    assert_eq!(w.p10_linked_node(), Some("h2"));
    let peer = w.p10_peer().expect("peer");
    assert_eq!(peer.links, 2, "seed {seed}: a new link");
    assert_eq!(numnicks(&w), before, "seed {seed}: renumbered");
    // h1 is a hub now and has a server of its own; h2, the gateway, has none.
    let ours: BTreeSet<ServerNumeric> = peer.mirror.ours.keys().copied().collect();
    assert!(
        ours.contains(&member_numeric("h1")) && !ours.contains(&member_numeric("h2")),
        "seed {seed}: {ours:?}"
    );
    assert_bursts_ended(&w, seed, "handoff_keeps_numnicks: moved to h2");
    w.trace_hash()
}

#[test]
fn p10_handoff_keeps_numnicks() {
    handoff_keeps_numnicks(22);
}

/// The two-stage netsplit as P10 sees it: while h4 is only soft split (stage 1) nothing reaches the tree; when the
/// `Netsplit` ends the soft split (stage 2) exactly one `SQUIT`, of h4's server, takes its users with it (no
/// `QUIT`s); at the heal h4's server joins again as a netjoin (`S` bursting, its users, its `EB`, its `EA`), the tree
/// is left with no server bursting or awaiting an ack, and its users keep their numnicks.
fn two_stage_split(seed: u64) -> [u8; 32] {
    const DELAY_MS: u64 = 30_000;
    let mut w = world_full(seed, "h1", WorldOptions::default(), |c| {
        c.netsplit_delay_ms = Some(DELAY_MS);
    });
    w.attach_p10_peer(peer());
    tree(&mut w);
    let carol = client(&mut w, "h4", "carol");
    let dave = client(&mut w, "h3", "dave");
    send(&mut w, carol, "JOIN #c");
    send(&mut w, dave, "JOIN #c");
    settle(&mut w, seed, "two_stage_split: linked");
    let peer = w.p10_peer().expect("peer");
    let carol_n = peer.user("carol").expect("carol");
    let h4 = member_numeric("h4");
    let h4_name = peer.mirror.ours[&h4].name.clone();
    let mark = peer.received.len();
    w.partition(&[
        vec!["h1".into(), "h2".into(), "h3".into()],
        vec!["h4".into()],
    ]);
    w.run_for_ms(DELAY_MS / 2);
    assert!(
        !w.node("h1").expect("alive").state().soft_split.is_empty(),
        "seed {seed}: h4 is soft split"
    );
    let stage1 = received_since(&w, mark);
    let shown: Vec<&String> = stage1
        .iter()
        .filter(|l| l.contains(" SQ ") || l.starts_with(&carol_n.to_string()))
        .collect();
    assert!(
        shown.is_empty(),
        "seed {seed}: stage 1 showed on P10: {shown:?}"
    );
    assert_eq!(w.p10_peer().expect("peer").user("carol"), Some(carol_n));
    w.run_for_ms(DELAY_MS);
    assert!(
        w.node("h1").expect("alive").state().soft_split.is_empty(),
        "seed {seed}: the Netsplit applied"
    );
    let stage2 = received_since(&w, mark);
    let squits: Vec<&String> = stage2.iter().filter(|l| l.contains(" SQ ")).collect();
    assert_eq!(squits.len(), 1, "seed {seed}: {stage2:?}");
    assert!(
        squits[0].starts_with(&format!("{} SQ {h4_name} ", sn(MESH_NUM))),
        "seed {seed}: {squits:?}"
    );
    assert!(
        !stage2
            .iter()
            .any(|l| l.starts_with(&format!("{carol_n} Q"))),
        "seed {seed}: no QUIT for h4's users: {stage2:?}"
    );
    assert_eq!(w.p10_peer().expect("peer").user("carol"), None);
    let mark = w.p10_peer().expect("peer").received.len();
    w.heal();
    settle(&mut w, seed, "two_stage_split: healed");
    let heal = received_since(&w, mark);
    assert!(
        heal.iter().any(
            |l| l.starts_with(&format!("{} S {h4_name} 2 0 ", sn(MESH_NUM))) && l.contains(" J10 ")
        ),
        "seed {seed}: {heal:?}"
    );
    let eb = heal.iter().position(|l| *l == format!("{h4} EB"));
    let ea = heal.iter().position(|l| *l == format!("{h4} EA"));
    assert!(
        eb.is_some() && ea == eb.map(|i| i + 1),
        "seed {seed}: its EB, then its EA: {heal:?}"
    );
    assert_bursts_ended(&w, seed, "two_stage_split: healed");
    assert_eq!(
        w.p10_peer().expect("peer").user("carol"),
        Some(carol_n),
        "seed {seed}: carol keeps her numnick"
    );
    w.trace_hash()
}

#[test]
fn p10_two_stage_split() {
    two_stage_split(23);
}

// ---- Burst flags (ircu2 FLAG_BURST / FLAG_BURST_ACK, m_server.c ms_server, m_endburst.c) ----

/// The tree tracked the border's own server on the current link, and has none of the border's servers bursting
/// (`MAP` `*`) or awaiting the ack of its burst (`!`).
#[track_caller]
fn assert_bursts_ended(w: &World, seed: u64, what: &str) {
    let peer = w.p10_peer().expect("peer");
    assert!(peer.registered(), "seed {seed}: {what}: not linked");
    assert_eq!(
        peer.burst_flags.get(&sn(MESH_NUM)),
        Some(&BurstFlags::default()),
        "seed {seed}: {what}: the border's server"
    );
    assert_eq!(
        peer.unsettled(),
        Vec::new(),
        "seed {seed}: {what}: {:#?}",
        peer.wire.iter().rev().take(40).collect::<Vec<_>>()
    );
}

/// The lines the border sent on the current link, from its `SERVER` on.
fn this_link(w: &World) -> Vec<String> {
    let received = &w.p10_peer().expect("peer").received;
    let start = received
        .iter()
        .rposition(|l| l.starts_with("SERVER "))
        .expect("the border's SERVER");
    received[start..].to_vec()
}

/// The net burst as ircu2's `server_estab` sends it (`s_serv.c` 227-279): the member servers, already past their
/// own bursts, are `P10` (`IsBurst` is false), so they get no `EB` or `EA`; the border's own server is bursting
/// from its `SERVER` (`J10`) until its `EB`, and awaits the ack until it answers the tree's `EB` with `EA`.
fn initial_burst_flags(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    client(&mut w, "h2", "alice");
    client(&mut w, "h4", "bob");
    settle(&mut w, seed, "initial_burst_flags: linked");
    assert_bursts_ended(&w, seed, "initial_burst_flags: linked");
    let mesh = sn(MESH_NUM);
    let lines = this_link(&w);
    assert!(lines[0].contains(" J10 "), "seed {seed}: {lines:?}");
    let intros: Vec<&String> = lines
        .iter()
        .filter(|l| l.starts_with(&format!("{mesh} S ")))
        .collect();
    assert_eq!(intros.len(), 4, "seed {seed}: {lines:?}");
    assert!(
        intros.iter().all(|l| l.contains(" P10 ")),
        "seed {seed}: {intros:?}"
    );
    let ends: Vec<&String> = lines
        .iter()
        .filter(|l| l.ends_with(" EB") || l.ends_with(" EA"))
        .collect();
    assert_eq!(
        ends,
        [&format!("{mesh} EB"), &format!("{mesh} EA")],
        "seed {seed}: {lines:?}"
    );
    w.trace_hash()
}

#[test]
fn p10_initial_burst_flags() {
    initial_burst_flags(24);
}

/// A member that joins the mesh while the P10 link is up (h4 comes up after the link): its server is introduced as
/// an ircu2 hub relays a server linking behind it (`ms_server` passes the `S` on with `J10`, `m_endburst.c` 122
/// and 161 pass its `EB` and `EA` on). Exactly `S … J10`, `EB`, `EA` from the new server, which the tree no longer
/// has marked bursting or awaiting an ack.
fn new_member_netjoin(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    let net = w.node("h4").expect("alive").network().clone();
    w.kill("h4");
    w.run_for_ms(10_000);
    w.attach_p10_peer(peer());
    tree(&mut w);
    w.run_for_ms(10_000);
    let h4 = member_numeric("h4");
    let peer = w.p10_peer().expect("peer");
    assert!(
        peer.registered() && !peer.mirror.ours.contains_key(&h4),
        "seed {seed}: h4 is not shown while it is away"
    );
    assert_bursts_ended(&w, seed, "new_member_netjoin: linked");
    let mark = peer.received.len();
    w.restart("h4", node_config("h4", id_of("h4"), &net));
    settle(&mut w, seed, "new_member_netjoin: h4 joined");
    let peer = w.p10_peer().expect("peer");
    assert_eq!(peer.links, 1, "seed {seed}: the link stayed up");
    let name = peer.mirror.ours[&h4].name.clone();
    let mesh = sn(MESH_NUM);
    let seen: Vec<String> = received_since(&w, mark)
        .into_iter()
        .filter(|l| l.starts_with(&format!("{mesh} S {name} ")) || l.starts_with(&format!("{h4} ")))
        .collect();
    assert_eq!(seen.len(), 3, "seed {seed}: {seen:?}");
    assert!(
        seen[0].starts_with(&format!("{mesh} S {name} 2 0 "))
            && seen[0].ends_with(&format!(" J10 {h4}]]] +6 :ircu3 mesh server")),
        "seed {seed}: {seen:?}"
    );
    assert_eq!(
        seen[1..],
        [format!("{h4} EB"), format!("{h4} EA")],
        "seed {seed}: {seen:?}"
    );
    assert_bursts_ended(&w, seed, "new_member_netjoin: h4 joined");
    w.trace_hash()
}

#[test]
fn p10_new_member_netjoin() {
    new_member_netjoin(25);
}

/// A service member's pseudo-users over P10: one introduced `+o` (its grant lists `o`) and on TLS (the service's
/// default) has `+oz` in its `N` line, with the fingerprint argument `_` (no client certificate) only with
/// `network_features`; one introduced without TLS has no `+z`. A KILL of a mesh client the service makes with the
/// first as the source (`by`) reaches the tree as a `D` from its numnick, naming it in the path. The service member
/// `x` (id 9) hangs off the hub h2.
fn service_pseudo_users_over_p10(seed: u64, network_features: bool) -> [u8; 32] {
    use ircu3_core::event::ServiceAct;
    use ircu3_core::service::{Scope, ServiceGrant};
    use ircu3_core::state::UserModes;
    use ircu3_node::config::Role;
    const OPER: SessionId = SessionId(0x5e_0001);
    let mut members = members();
    members.push(("x".to_string(), ServerId(9)));
    let mut links = links();
    links.push(("x".to_string(), "h2".to_string()));
    let mut net = network_config(&members, &links);
    for m in &mut net.members {
        if m.name == "x" {
            m.role = Role::Service;
            m.address = None;
        }
    }
    let specs = members
        .iter()
        .map(|(name, id)| SimNodeSpec {
            name: name.clone(),
            config: node_config(name, id.0, &net),
        })
        .collect();
    let mut w = World::with_options(seed, specs, links, WorldOptions::default());
    w.run_for_ms(BOOT_MS + 4_000);
    let mut c: NetConfig = w
        .node("h2")
        .expect("alive")
        .network()
        .to_net_config(1, netconfig::public_key(&SECRET));
    for m in &mut c.members {
        if m.name == "h1" {
            m.role = NetRole::Gateway;
            m.votes = 0;
            m.address = None;
        }
    }
    c.p10 = Some(Box::new(P10Config {
        name: MESH.into(),
        numeric: ircu3_core::p10::ServerNumeric(MESH_NUM),
        description: "the mesh".into(),
        gateway: "h1".into(),
        oper_class: "oper".into(),
        uworld: vec![SERVICES.into()],
        servers: Vec::new(),
        uplinks: vec![HUB.into()],
        network_features,
        network_time: false,
    }));
    c.services = vec![ServiceGrant {
        nicks: vec!["Oper*".into()],
        umodes: "o".into(),
        ..ServiceGrant::new("x", &[Scope::Pseudo, Scope::UserKill])
    }];
    let request = RequestId(1 << 40);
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
        "seed {seed}: {:?}",
        w.outputs_for(request)
    );
    w.attach_p10_peer(peer());
    tree(&mut w);
    client(&mut w, "h3", "victim");
    settle(&mut w, seed, "service over p10: linked");
    let victim = w.p10_peer().expect("peer").user("victim").expect("victim");
    let mark = w.p10_peer().expect("peer").received.len();
    inject(
        &mut w,
        "x",
        InjectOp::Introduce {
            account_id: 0,
            account_flags: 0,
            tls_fingerprint: None,
            session: OPER,
            nick: "Oper1".into(),
            ident: "oper".into(),
            host: "services.simnet".into(),
            ip: "127.0.0.1".into(),
            realname: "clone".into(),
            account: None,
            umodes: UserModes {
                pseudo_oper: true,
                ..UserModes::default()
            },
            tls: true,
            invisible: false,
            hydra: None,
        },
    );
    inject(
        &mut w,
        "x",
        InjectOp::Introduce {
            account_id: 0,
            account_flags: 0,
            tls_fingerprint: None,
            session: SessionId(0x5e_0002),
            nick: "Oper2".into(),
            ident: "oper".into(),
            host: "services.simnet".into(),
            ip: "127.0.0.1".into(),
            realname: "clone".into(),
            account: None,
            umodes: UserModes::default(),
            tls: false,
            invisible: false,
            hydra: None,
        },
    );
    settle(&mut w, seed, "service over p10: introduced");
    let lines = received_since(&w, mark);
    let n_line = |nick: &str| {
        lines
            .iter()
            .find(|l| l.split(' ').nth(2) == Some(nick))
            .unwrap_or_else(|| panic!("seed {seed}: no N for {nick}: {lines:?}"))
            .clone()
    };
    let oper1 = n_line("Oper1");
    let fields: Vec<&str> = oper1.split(' ').collect();
    assert!(
        fields[1] == "N" && fields[7] == "+oz",
        "seed {seed}: {oper1}"
    );
    assert_eq!(fields[8] == "_", network_features, "seed {seed}: {oper1}");
    let oper2 = n_line("Oper2");
    let fields: Vec<&str> = oper2.split(' ').collect();
    assert!(
        fields[1] == "N" && !fields[7].contains('z') && fields[8] != "_",
        "seed {seed}: {oper2}"
    );
    let numnick = w.p10_peer().expect("peer").user("Oper1").expect("Oper1");

    let mark = w.p10_peer().expect("peer").received.len();
    let target = w
        .node("h1")
        .expect("alive")
        .state()
        .users
        .iter()
        .find(|(_, u)| u.nick == "victim")
        .map(|(s, _)| *s)
        .expect("victim on the mesh");
    inject(
        &mut w,
        "x",
        InjectOp::ServiceAct {
            act: ServiceAct::Kill {
                target,
                reason: "drone".into(),
            },
            by: Some(OPER),
        },
    );
    settle(&mut w, seed, "service over p10: killed");
    let lines = received_since(&w, mark);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with(&format!("{numnick} D {victim} :"))
                && l.contains("Oper1")
                && l.ends_with("(drone)")),
        "seed {seed}: {lines:?}"
    );
    assert_eq!(w.p10_peer().expect("peer").user("victim"), None);
    w.trace_hash()
}

#[test]
fn p10_service_pseudo_users() {
    service_pseudo_users_over_p10(24, false);
}

#[test]
fn p10_service_pseudo_users_with_network_features() {
    service_pseudo_users_over_p10(24, true);
}

/// What an ircu2 server makes of a received `D` line (`ms_kill`, `do_kill` in `m_kill.c`): the victim's exit reason,
/// `Killed (<the source's name> <the text after the path>)`.
fn ircu2_kill_quit(peer: &SimP10Peer, line: &str) -> String {
    let source = line.split(' ').next().unwrap_or_default();
    let source = match source.len() {
        2 => ServerNumeric::parse(source).map(Source::Server),
        _ => ClientNumeric::parse(source).map(Source::User),
    };
    let path = line.split_once(" :").map(|(_, p)| p).unwrap_or_default();
    let msg = path
        .split_once(' ')
        .map_or("(No reason supplied)", |(_, m)| m);
    format!("Killed ({} {msg})", peer.mirror.source_name(source))
}

/// The usual four nodes plus the service member `x` (id 9) hanging off the hub h2, with operator blocks, and signed
/// config 1 making h1 the border and giving `x` `grant`.
fn service_world(seed: u64, grant: ircu3_core::service::ServiceGrant) -> World {
    use ircu3_node::config::Role;
    let mut members = members();
    members.push(("x".to_string(), ServerId(9)));
    let mut links = links();
    links.push(("x".to_string(), "h2".to_string()));
    let mut net = network_config(&members, &links);
    for m in &mut net.members {
        if m.name == "x" {
            m.role = Role::Service;
            m.address = None;
        }
    }
    let specs = members
        .iter()
        .map(|(name, id)| SimNodeSpec {
            name: name.clone(),
            config: node_config(name, id.0, &net),
        })
        .collect();
    let mut w = World::with_options(seed, specs, links, oper_options());
    w.run_for_ms(BOOT_MS + 4_000);
    let mut c: NetConfig = w
        .node("h2")
        .expect("alive")
        .network()
        .to_net_config(1, netconfig::public_key(&SECRET));
    for m in &mut c.members {
        if m.name == "h1" {
            m.role = NetRole::Gateway;
            m.votes = 0;
            m.address = None;
        }
    }
    c.p10 = Some(Box::new(P10Config {
        name: MESH.into(),
        numeric: ircu3_core::p10::ServerNumeric(MESH_NUM),
        description: "the mesh".into(),
        gateway: "h1".into(),
        oper_class: "oper".into(),
        uworld: vec![SERVICES.into()],
        servers: Vec::new(),
        uplinks: vec![HUB.into()],
        network_features: false,
        network_time: false,
    }));
    c.services = vec![grant];
    let request = RequestId(1 << 40);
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
        "seed {seed}: {:?}",
        w.outputs_for(request)
    );
    w
}

/// Mesh kills of P10 users reach the tree as ircu2 relays a remote kill (`m_kill.c` 134): a `D` from the killer with
/// the path `<server>!<host>!<nick>` (a mesh operator on h2; the service x's pseudo-user) or `<server>!<server>` (x's
/// server-sourced act, from x's P10 server), the reason in parentheses; the tree quits the victims with `Killed
/// (<killer> (<reason>))`. The service member `x` (id 9) hangs off the hub h2.
fn mesh_kills_of_p10_users(seed: u64) -> [u8; 32] {
    use ircu3_core::event::ServiceAct;
    use ircu3_core::service::{Scope, ServiceGrant};
    use ircu3_core::state::UserModes;
    const PSEUDO: SessionId = SessionId(0x5e_0002);
    let mut w = service_world(
        seed,
        ServiceGrant {
            nicks: vec!["Oper*".into()],
            umodes: "o".into(),
            ..ServiceGrant::new("x", &[Scope::Pseudo, Scope::UserKill])
        },
    );
    w.attach_p10_peer(peer());
    tree(&mut w);
    let [carol, dave, erin] = w.with_p10_peer(|p, now| {
        ["carol", "dave", "erin"].map(|nick| p.add_user(None, &NewUser::plain(nick), now))
    });
    let op = oper(&mut w, "h2", "op");
    settle(&mut w, seed, "mesh kills: linked");
    inject(
        &mut w,
        "x",
        InjectOp::Introduce {
            account_id: 0,
            account_flags: 0,
            tls_fingerprint: None,
            session: PSEUDO,
            nick: "Oper2".into(),
            ident: "oper".into(),
            host: "services.simnet".into(),
            ip: "127.0.0.1".into(),
            realname: "clone".into(),
            account: None,
            umodes: UserModes::default(),
            tls: false,
            invisible: false,
            hydra: None,
        },
    );
    settle(&mut w, seed, "mesh kills: introduced");
    let session = |w: &World, nick: &str| {
        w.node("h1")
            .expect("alive")
            .state()
            .users
            .iter()
            .find(|(_, u)| u.nick == nick)
            .map(|(s, _)| *s)
            .unwrap_or_else(|| panic!("seed {seed}: {nick} on the mesh"))
    };
    let op_host = w.node("h1").expect("alive").state().users[&session(&w, "op")]
        .host
        .clone();
    let peer_user = |w: &World, nick: &str| w.p10_peer().expect("peer").user(nick);
    let op_n = peer_user(&w, "op").expect("op");
    let pseudo_n = peer_user(&w, "Oper2").expect("Oper2");
    // One kill: the exact `D` line the tree gets, and the victim's exit reason there.
    let kill = |w: &mut World, what: &str, act: &dyn Fn(&mut World), want: String, quit: &str| {
        let mark = w.p10_peer().expect("peer").received.len();
        act(w);
        settle(w, seed, what);
        let lines = received_since(w, mark);
        let kills: Vec<&String> = lines.iter().filter(|l| l.contains(" D ")).collect();
        assert_eq!(kills, [&want], "seed {seed}: {what}: {lines:?}");
        assert_eq!(
            ircu2_kill_quit(w.p10_peer().expect("peer"), &want),
            quit,
            "seed {seed}: {what}"
        );
    };
    // A mesh operator on h2.
    kill(
        &mut w,
        "operator kill",
        &|w| send(w, op, "KILL carol :spam"),
        format!("{op_n} D {carol} :h2.simnet!{op_host}!op (spam)"),
        "Killed (op (spam))",
    );
    // x's server-sourced act: from x's P10 server (the mesh's numeric plus 9).
    let target = session(&w, "dave");
    let x = sn(MESH_NUM + 9);
    kill(
        &mut w,
        "service kill",
        &|w| {
            inject(
                w,
                "x",
                InjectOp::ServiceAct {
                    act: ServiceAct::Kill {
                        target,
                        reason: "drone".into(),
                    },
                    by: None,
                },
            );
        },
        format!("{x} D {dave} :x.simnet!x.simnet (drone)"),
        "Killed (x.simnet (drone))",
    );
    // x's act through its pseudo-user.
    let target = session(&w, "erin");
    kill(
        &mut w,
        "pseudo-user kill",
        &|w| {
            inject(
                w,
                "x",
                InjectOp::ServiceAct {
                    act: ServiceAct::Kill {
                        target,
                        reason: "clone".into(),
                    },
                    by: Some(PSEUDO),
                },
            );
        },
        format!("{pseudo_n} D {erin} :x.simnet!services.simnet!Oper2 (clone)"),
        "Killed (Oper2 (clone))",
    );
    for nick in ["carol", "dave", "erin"] {
        assert_eq!(peer_user(&w, nick), None, "seed {seed}: {nick} gone");
    }
    w.trace_hash()
}

/// The services server's `OM <mesh user> +o/-o/+x`: only the user's own server applies it (ircu2 `ms_opmode`), and
/// its `send_umode_out` tells every server, the services' side included, with `<numnick> M <nick> <change>`. The
/// tree applies nothing itself here (the `OM` is sent raw), so it learns the change only from the mesh's `M`.
fn services_opmode_reaches_the_tree(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let _alice = client(&mut w, "h2", "alice");
    settle(&mut w, seed, "opmode: linked");
    let svc = sn(SERVICES_NUM);
    let alice_n = w.p10_peer().expect("peer").user("alice").expect("alice");
    let umodes = |w: &World| {
        w.p10_peer().expect("peer").mirror.users[&alice_n]
            .umodes
            .clone()
    };
    let step = |w: &mut World, line: String, want: &[&str], what: &str| {
        let mark = w.p10_peer().expect("peer").received.len();
        w.with_p10_peer(|p, _| p.send_raw(&line));
        settle(w, seed, what);
        let lines = received_since(w, mark);
        let modes: Vec<&String> = lines.iter().filter(|l| l.contains(" M alice")).collect();
        let want: Vec<String> = want
            .iter()
            .map(|m| format!("{alice_n} M alice :{m}"))
            .collect();
        assert_eq!(
            modes,
            want.iter().collect::<Vec<_>>(),
            "seed {seed}: {what}: {lines:?}"
        );
    };
    step(
        &mut w,
        format!("{svc} OM {alice_n} +o"),
        &["+o", "+wg"],
        "opmode +o",
    );
    assert!(umodes(&w).has('o'), "seed {seed}: the tree sees alice +o");
    step(
        &mut w,
        format!("{svc} OM {alice_n} -o"),
        &["-o"],
        "opmode -o",
    );
    assert!(!umodes(&w).has('o'), "seed {seed}: the tree sees alice -o");
    w.with_p10_peer(|p, now| p.account(svc, alice_n, "alice", now));
    settle(&mut w, seed, "opmode: account");
    step(
        &mut w,
        format!("{svc} OM {alice_n} +x"),
        &["+x"],
        "opmode +x",
    );
    assert!(umodes(&w).has('x'), "seed {seed}: the tree sees alice +x");
    w.trace_hash()
}

/// A P10 `KICK` of a mesh user is acknowledged by the user's server with the user's `PART` towards the tree (ircu2
/// `make_zombie`), so no zombie member is left there; nothing else about the kick goes back.
fn p10_kick_of_a_mesh_user(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let alice = client(&mut w, "h2", "alice");
    send(&mut w, alice, "JOIN #chan");
    settle(&mut w, seed, "kick: joined");
    let svc = sn(SERVICES_NUM);
    let alice_n = w.p10_peer().expect("peer").user("alice").expect("alice");
    let mark = w.p10_peer().expect("peer").received.len();
    w.with_p10_peer(|p, now| p.kick(Source::Server(svc), "#chan", alice_n, "behave", now));
    settle(&mut w, seed, "kick: kicked");
    let lines = received_since(&w, mark);
    let about: Vec<&String> = lines.iter().filter(|l| l.contains("#chan")).collect();
    assert_eq!(
        about,
        [&format!("{alice_n} L #chan")],
        "seed {seed}: {lines:?}"
    );
    assert!(
        chan(&w, "h1", "#chan").is_none_or(|c| c
            .members
            .keys()
            .all(|s| { w.node("h1").expect("alive").state().users[s].nick != "alice" })),
        "seed {seed}: alice kicked on the mesh"
    );
    w.trace_hash()
}

#[test]
fn p10_kick_of_a_mesh_user_is_acknowledged() {
    p10_kick_of_a_mesh_user(28);
}

/// A mesh `KICK` of a mesh user from another server (here alice on h2 kicks bob on h3) is followed by bob's `PART`,
/// as bob's own server acknowledges a kick in ircu2 (`make_zombie`): the tree, which holds a kicked member as a zombie
/// until that acknowledgement, then has no zombie of bob left.
fn mesh_kick_of_a_mesh_user(seed: u64) -> [u8; 32] {
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    tree(&mut w);
    let alice = client(&mut w, "h2", "alice");
    send(&mut w, alice, "JOIN #chan");
    w.run_for_ms(500);
    let bob = client(&mut w, "h3", "bob");
    send(&mut w, bob, "JOIN #chan");
    w.with_p10_peer(|p, now| {
        let pete = p.add_user(None, &NewUser::plain("pete"), now);
        p.join(pete, "#chan", now);
    });
    settle(&mut w, seed, "mesh kick: joined");
    let peer = w.p10_peer().expect("peer");
    let alice_n = peer.user("alice").expect("alice");
    let bob_n = peer.user("bob").expect("bob");
    let mark = peer.received.len();
    send(&mut w, alice, "KICK #chan bob :out");
    settle(&mut w, seed, "mesh kick: kicked");
    let lines = received_since(&w, mark);
    let about: Vec<&String> = lines.iter().filter(|l| l.contains("#chan")).collect();
    assert_eq!(
        about,
        [
            &format!("{alice_n} K #chan {bob_n} :out"),
            &format!("{bob_n} L #chan"),
        ],
        "seed {seed}: {lines:?}"
    );
    let c = w.p10_peer().expect("peer").mirror.channel("#chan").cloned();
    assert!(
        c.is_some_and(|c| c.zombies.is_empty() && !c.members.contains_key(&bob_n)),
        "seed {seed}"
    );
    w.trace_hash()
}

#[test]
fn p10_mesh_kick_of_a_mesh_user_is_acknowledged() {
    mesh_kick_of_a_mesh_user(29);
}

/// A service bot recreating a channel after it kicked the channel's op and lost it. The service member `x` (zero
/// votes) kicks iron, a mesh client and `#opers`' op, as a ccontrol-like bot kicks non-operators; x then dies, which
/// takes its bot and with it the mesh's `#opers`. Restarted, x introduces its bot again, which joins `#opers` (creating
/// it) while iron joins back: the tree's `#opers` then has the mesh's timestamp and ops. Before, the kick reached the
/// tree without iron's `PART`, so the tree kept iron as a zombie and its `#opers` outlived the mesh's with the old
/// timestamp; the `CREATE`s that recreated it were refused op there (bounced, or dropped while x's server was still
/// bursting), and the ops on the two sides differed.
fn service_bot_recreates_a_channel(seed: u64) -> [u8; 32] {
    use ircu3_core::event::ServiceAct;
    use ircu3_core::service::{Scope, ServiceGrant};
    use ircu3_core::state::UserModes;
    let grant = ServiceGrant {
        nicks: vec!["euworld".into()],
        umodes: "ok".into(),
        ..ServiceGrant::new(
            "x",
            &[
                Scope::Pseudo,
                Scope::ChannelJoin,
                Scope::ChannelMode,
                Scope::ChannelKick,
            ],
        )
    };
    let mut w = service_world(seed, grant);
    let net = w.node("x").expect("x").network().clone();
    w.attach_p10_peer(peer());
    tree(&mut w);
    let bot = |w: &mut World, session: SessionId| {
        inject(
            w,
            "x",
            InjectOp::Introduce {
                account_id: 0,
                account_flags: 0,
                tls_fingerprint: None,
                session,
                nick: "euworld".into(),
                ident: "uworld".into(),
                host: "services.simnet".into(),
                ip: "127.0.0.1".into(),
                realname: "ccontrol".into(),
                account: None,
                umodes: UserModes {
                    pseudo_oper: true,
                    chserv: true,
                    ..UserModes::default()
                },
                tls: true,
                invisible: false,
                hydra: None,
            },
        );
        inject(
            w,
            "x",
            InjectOp::Join {
                session,
                channel: "#opers".into(),
                key: None,
            },
        );
    };
    let iron = client(&mut w, "h3", "iron");
    send(&mut w, iron, "JOIN #opers");
    settle(&mut w, seed, "recreate: iron in");
    bot(&mut w, SessionId(0x5e_0001));
    settle(&mut w, seed, "recreate: bot in");
    let iron_s = w
        .node("h1")
        .expect("h1")
        .state()
        .users
        .iter()
        .find(|(_, u)| u.nick == "iron")
        .map(|(s, _)| *s)
        .expect("iron");
    inject(
        &mut w,
        "x",
        InjectOp::ServiceAct {
            act: ServiceAct::Kick {
                channel: "#opers".into(),
                target: iron_s,
                reason: "not an operator".into(),
            },
            by: None,
        },
    );
    settle(&mut w, seed, "recreate: iron kicked");
    w.kill("x");
    w.run_for_ms(5_000);
    assert!(chan(&w, "h1", "#opers").is_none(), "seed {seed}");
    w.restart("x", node_config("x", 9, &net));
    w.run_for_ms(5_000);
    bot(&mut w, SessionId(0x5e_0002));
    send(&mut w, iron, "JOIN #opers");
    settle(&mut w, seed, "recreate: bot back");
    let c = chan(&w, "h1", "#opers")
        .expect("#opers on the mesh")
        .clone();
    let st = w.node("h1").expect("h1").state();
    let ops: Vec<(String, bool)> = c
        .members
        .iter()
        .map(|(s, m)| (st.users[s].nick.clone(), m.op))
        .collect();
    assert_eq!(
        ops,
        [("euworld".to_string(), true), ("iron".to_string(), false)],
        "seed {seed}"
    );
    let peer = w.p10_peer().expect("peer");
    let pc = peer.mirror.channel("#opers").expect("#opers on the tree");
    assert_eq!(pc.ts, c.created.wall_ms / 1000, "seed {seed}");
    assert!(
        peer.mirror
            .is_op("#opers", peer.user("euworld").expect("euworld")),
        "seed {seed}"
    );
    w.trace_hash()
}

#[test]
fn p10_service_bot_recreates_a_channel() {
    service_bot_recreates_a_channel(30);
}

/// The nicks and op status of `channel`'s members on `node`, sorted by nick.
fn mesh_ops(w: &World, node: &str, channel: &str) -> Vec<(String, bool)> {
    let st = w.node(node).expect("node").state();
    let mut ops: Vec<(String, bool)> = chan(w, node, channel)
        .expect("channel")
        .members
        .iter()
        .map(|(s, m)| (st.users[s].nick.clone(), m.op))
        .collect();
    ops.sort();
    ops
}

/// The nicks and op status of `channel`'s members on the tree, sorted by nick.
fn tree_ops(w: &World, channel: &str) -> Vec<(String, bool)> {
    let peer = w.p10_peer().expect("peer");
    let c = peer.mirror.channel(channel).expect("channel on the tree");
    let mut ops: Vec<(String, bool)> = c
        .members
        .iter()
        .map(|(n, m)| (peer.mirror.users[n].nick.clone(), m.op.is_some()))
        .collect();
    ops.sort();
    ops
}

/// A service's burst join (`ServiceAct::BurstJoin`, GNUWorld's `xServer::JoinChannel`) after its server's `EB`: the
/// service `x`, linked from the start, introduces its bot `euworld` and burst-joins it opped into `#opers`, which a
/// mesh client created (op) and a P10 user joined. The tree gets GNUWorld's post-burst lines (`server.cc` 1478-1497):
/// the bot's `J #opers <ts>` and `<x's server> M #opers +o <bot> <ts>`; both sides end with the bot and iron opped
/// at the same TS, and iron sees the bot's `JOIN` and then a server `MODE +o`. Then an older TS on `#old`
/// (`channel.burst.ts`): the mesh wipes its side and takes the TS, the tree gets a `BURST` from x's server and does
/// the same (`m_burst.c` 281-360): only the bot is opped, on both sides, at the older TS. Last, x restarts and
/// burst-joins a new bot as soon as it is up, before the tree is shown its server again: the membership goes in that
/// server's netjoin as its `BURST`, before its `EB`, as ircu2 relays a linking server's burst.
fn service_burst_joins(seed: u64) -> [u8; 32] {
    use ircu3_core::event::ServiceAct;
    use ircu3_core::service::{Scope, ServiceGrant};
    use ircu3_core::state::{ChannelModes, UserModes};
    const BOT: SessionId = SessionId(0x5e_0001);
    let grant = ServiceGrant {
        nicks: vec!["euworld".into()],
        umodes: "ok".into(),
        ..ServiceGrant::new(
            "x",
            &[Scope::Pseudo, Scope::ChannelBurst, Scope::ChannelBurstTs],
        )
    };
    let mut w = service_world(seed, grant);
    w.attach_p10_peer(peer());
    tree(&mut w);
    let iron = client(&mut w, "h3", "iron");
    send(&mut w, iron, "JOIN #opers");
    settle(&mut w, seed, "burst join: iron in");
    w.with_p10_peer(|p, now| {
        let fred = p.add_user(Some(sn(LEAF_NUM)), &NewUser::plain("fred"), now);
        p.join(fred, "#opers", now);
    });
    settle(&mut w, seed, "burst join: fred in");
    let bot_intro = |session: SessionId| InjectOp::Introduce {
        account_id: 0,
        account_flags: 0,
        tls_fingerprint: None,
        session,
        nick: "euworld".into(),
        ident: "uworld".into(),
        host: "services.simnet".into(),
        ip: "127.0.0.1".into(),
        realname: "ccontrol".into(),
        account: None,
        umodes: UserModes {
            pseudo_oper: true,
            chserv: true,
            ..UserModes::default()
        },
        tls: true,
        invisible: false,
        hydra: None,
    };
    inject(&mut w, "x", bot_intro(BOT));
    settle(&mut w, seed, "burst join: bot introduced");
    let x = sn(MESH_NUM + 9);
    let bot = w
        .p10_peer()
        .expect("peer")
        .user("euworld")
        .expect("euworld on the tree");
    let ts = chan(&w, "h1", "#opers").expect("#opers").created.wall_ms / 1000;
    let mark = w.p10_peer().expect("peer").received.len();
    w.client_take_lines(iron);
    let burst_join = |channel: &str, ts: Option<u64>| InjectOp::ServiceAct {
        act: ServiceAct::BurstJoin {
            channel: channel.into(),
            ts,
            modes: ChannelModes::default(),
            op: true,
            voice: false,
        },
        by: Some(BOT),
    };
    // Without a pseudo-user: refused at submit, nothing applied.
    let mut server_form = burst_join("#opers", None);
    if let InjectOp::ServiceAct { by, .. } = &mut server_form {
        *by = None;
    }
    let r = w.inject("x", server_form).expect("x");
    w.run_for_ms(500);
    assert!(
        w.outputs_for(r).iter().any(|o| matches!(
            o,
            Output::Refused { reason, .. } if reason == ircu3_node::node::SERVER_BURST_JOIN_REFUSED
        )),
        "seed {seed}: {:?}",
        w.outputs_for(r)
    );
    assert!(received_since(&w, mark).is_empty(), "seed {seed}");
    inject(&mut w, "x", burst_join("#opers", None));
    settle(&mut w, seed, "burst join: #opers");
    let seen = received_since(&w, mark);
    assert!(
        seen.contains(&format!("{bot} J #opers {ts}"))
            && seen.contains(&format!("{x} M #opers +o {bot} {ts}")),
        "seed {seed}: {seen:?}"
    );
    let ops_opers = vec![
        ("euworld".to_string(), true),
        ("fred".to_string(), false),
        ("iron".to_string(), true),
    ];
    assert_eq!(mesh_ops(&w, "h1", "#opers"), ops_opers, "seed {seed}");
    assert_eq!(tree_ops(&w, "#opers"), ops_opers, "seed {seed}");
    let pc = w
        .p10_peer()
        .expect("peer")
        .mirror
        .channel("#opers")
        .expect("#opers");
    assert_eq!(pc.ts, ts, "seed {seed}");
    assert_eq!(
        chan(&w, "h1", "#opers").expect("#opers").created.wall_ms / 1000,
        ts,
        "seed {seed}"
    );
    let lines = w.client_take_lines(iron);
    let join = lines
        .iter()
        .position(|l| l.starts_with(":euworld!") && l.contains(" JOIN #opers"));
    let mode = lines
        .iter()
        .position(|l| !l.contains('!') && l.contains(" MODE #opers +o euworld"));
    assert!(
        join.is_some() && mode.is_some() && join < mode,
        "seed {seed}: {lines:?}"
    );

    // An older TS: both sides wipe theirs and take it.
    send(&mut w, iron, "JOIN #old");
    settle(&mut w, seed, "burst join: #old");
    let old_ts = chan(&w, "h1", "#old").expect("#old").created.wall_ms / 1000;
    let mark = w.p10_peer().expect("peer").received.len();
    w.client_take_lines(iron);
    inject(&mut w, "x", burst_join("#old", Some(old_ts - 100)));
    settle(&mut w, seed, "burst join: #old older");
    // iron sees the bot's JOIN, then the wipe of its op and the bot's op in one server MODE, as an older BURST.
    let lines = w.client_take_lines(iron);
    let join = lines
        .iter()
        .position(|l| l.starts_with(":euworld!") && l.contains(" JOIN #old"));
    let mode = lines
        .iter()
        .position(|l| !l.contains('!') && l.contains(" MODE #old -o+o iron euworld"));
    assert!(
        join.is_some() && mode.is_some() && join < mode,
        "seed {seed}: {lines:?}"
    );
    let seen = received_since(&w, mark);
    assert!(
        seen.iter()
            .any(|l| l.starts_with(&format!("{x} B #old {} ", old_ts - 100))),
        "seed {seed}: {seen:?}"
    );
    let ops = vec![("euworld".to_string(), true), ("iron".to_string(), false)];
    assert_eq!(mesh_ops(&w, "h1", "#old"), ops, "seed {seed}");
    assert_eq!(tree_ops(&w, "#old"), ops, "seed {seed}");
    let pc = w
        .p10_peer()
        .expect("peer")
        .mirror
        .channel("#old")
        .expect("#old");
    assert_eq!(pc.ts, old_ts - 100, "seed {seed}");
    assert_eq!(
        chan(&w, "h1", "#old").expect("#old").created.wall_ms / 1000,
        old_ts - 100,
        "seed {seed}"
    );

    // x restarts (its bot goes with it) and burst-joins a new bot as soon as it is up: while its server's netjoin is
    // still on its way to the tree, the membership is part of that server's burst.
    let net = w.node("x").expect("x").network().clone();
    w.kill("x");
    w.run_for_ms(5_000);
    let mark = w.p10_peer().expect("peer").received.len();
    w.restart("x", node_config("x", 9, &net));
    for _ in 0..200 {
        w.run_for_ms(10);
        // Up, and its old bot gone (the restart's cleanup applied), so the new one takes the nick.
        if w.node("x")
            .is_some_and(|n| n.ready() && !n.state().users.values().any(|u| u.nick == "euworld"))
        {
            break;
        }
    }
    assert!(
        w.node("x").is_some_and(|n| n.ready()) && received_since(&w, mark).is_empty(),
        "seed {seed}: x is up and not yet shown again"
    );
    const BOT2: SessionId = SessionId(0x5e_0002);
    let mut requests = Vec::new();
    for op in [
        bot_intro(BOT2),
        InjectOp::ServiceAct {
            act: ServiceAct::BurstJoin {
                channel: "#opers".into(),
                ts: None,
                modes: ChannelModes::default(),
                op: true,
                voice: false,
            },
            by: Some(BOT2),
        },
    ] {
        requests.push(w.inject("x", op).expect("x"));
    }
    settle(&mut w, seed, "burst join: x back");
    for r in requests {
        assert!(
            w.outputs_for(r)
                .iter()
                .any(|o| matches!(o, Output::Created { .. })),
            "seed {seed}: {:?}",
            w.outputs_for(r)
        );
    }
    let bot = w
        .p10_peer()
        .expect("peer")
        .user("euworld")
        .expect("euworld on the tree");
    let seen: Vec<String> = received_since(&w, mark)
        .into_iter()
        .filter(|l| l.starts_with(&format!("{x} ")) || l.starts_with(&bot.to_string()))
        .collect();
    assert_eq!(seen.len(), 4, "seed {seed}: {seen:?}");
    assert!(
        seen[0].starts_with(&format!("{x} N euworld ")),
        "seed {seed}: {seen:?}"
    );
    assert_eq!(
        seen[1..],
        [
            format!("{x} B #opers {ts} {bot}:o"),
            format!("{x} EB"),
            format!("{x} EA"),
        ],
        "seed {seed}"
    );
    assert_eq!(mesh_ops(&w, "h1", "#opers"), ops_opers, "seed {seed}");
    assert_eq!(tree_ops(&w, "#opers"), ops_opers, "seed {seed}");
    w.trace_hash()
}

#[test]
fn p10_service_burst_joins() {
    service_burst_joins(31);
}

/// A service's older-TS burst join with `+i` (`channel.burst.ts`) into `#ride`, where mesh users iron and jill and the
/// tree's fred sit: every side kicks its own riders, as ircu2 servers do (`m_burst.c` 290-321). The mesh kicks iron
/// and jill (iron sees the server's `KICK #ride iron :Net Rider`) and tells the tree with their servers' `K`; the tree
/// gets the bot's `BURST` and kicks fred itself, once, from fred's server. No side kicks the other's users, and both
/// end with the bot alone, opped, at the older TS.
fn service_burst_join_net_riders(seed: u64) -> [u8; 32] {
    use ircu3_core::event::ServiceAct;
    use ircu3_core::service::{Scope, ServiceGrant};
    use ircu3_core::state::{ChannelModes, UserModes};
    const BOT: SessionId = SessionId(0x5e_0001);
    let grant = ServiceGrant {
        nicks: vec!["euworld".into()],
        umodes: "ok".into(),
        ..ServiceGrant::new(
            "x",
            &[Scope::Pseudo, Scope::ChannelBurst, Scope::ChannelBurstTs],
        )
    };
    let mut w = service_world(seed, grant);
    w.attach_p10_peer(peer());
    tree(&mut w);
    let iron = client(&mut w, "h3", "iron");
    let jill = client(&mut w, "h4", "jill");
    send(&mut w, iron, "JOIN #ride");
    send(&mut w, jill, "JOIN #ride");
    settle(&mut w, seed, "net riders: iron and jill in");
    let fred = w.with_p10_peer(|p, now| {
        let fred = p.add_user(Some(sn(LEAF_NUM)), &NewUser::plain("fred"), now);
        p.join(fred, "#ride", now);
        fred
    });
    settle(&mut w, seed, "net riders: fred in");
    inject(
        &mut w,
        "x",
        InjectOp::Introduce {
            account_id: 0,
            account_flags: 0,
            tls_fingerprint: None,
            session: BOT,
            nick: "euworld".into(),
            ident: "uworld".into(),
            host: "services.simnet".into(),
            ip: "127.0.0.1".into(),
            realname: "ccontrol".into(),
            account: None,
            umodes: UserModes {
                pseudo_oper: true,
                chserv: true,
                ..UserModes::default()
            },
            tls: true,
            invisible: false,
            hydra: None,
        },
    );
    settle(&mut w, seed, "net riders: bot introduced");
    let x = sn(MESH_NUM + 9);
    let ts = chan(&w, "h1", "#ride").expect("#ride").created.wall_ms / 1000;
    let iron_n = w.p10_peer().expect("peer").user("iron").expect("iron");
    let jill_n = w.p10_peer().expect("peer").user("jill").expect("jill");
    let mark = w.p10_peer().expect("peer").received.len();
    let sent_mark = w.p10_peer().expect("peer").sent.len();
    w.client_take_lines(iron);
    inject(
        &mut w,
        "x",
        InjectOp::ServiceAct {
            act: ServiceAct::BurstJoin {
                channel: "#ride".into(),
                ts: Some(ts - 100),
                modes: ChannelModes {
                    invite_only: true,
                    ..ChannelModes::default()
                },
                op: true,
                voice: false,
            },
            by: Some(BOT),
        },
    );
    settle(&mut w, seed, "net riders: older +i burst join");
    let lines = w.client_take_lines(iron);
    assert!(
        lines
            .iter()
            .any(|l| !l.contains('!') && l.ends_with(" KICK #ride iron :Net Rider")),
        "seed {seed}: {lines:?}"
    );
    let seen = received_since(&w, mark);
    assert!(
        seen.iter()
            .any(|l| l.starts_with(&format!("{x} B #ride {} +i ", ts - 100))),
        "seed {seed}: {seen:?}"
    );
    for n in [iron_n, jill_n] {
        let kicks: Vec<&String> = seen
            .iter()
            .filter(|l| l.contains(&format!(" K #ride {n} ")))
            .collect();
        assert_eq!(
            kicks,
            vec![&format!("{} K #ride {n} :Net Rider", n.server)],
            "seed {seed}: {seen:?}"
        );
    }
    let fred_kicks: Vec<String> = received_since(&w, mark)
        .into_iter()
        .chain(
            w.p10_peer().expect("peer").sent[sent_mark..]
                .iter()
                .cloned(),
        )
        .filter(|l| l.contains(&format!(" K #ride {fred} ")))
        .collect();
    assert_eq!(
        fred_kicks,
        vec![format!("{} K #ride {fred} :Net Rider", sn(LEAF_NUM))],
        "seed {seed}: fred is kicked once, by its own server"
    );
    let ops = vec![("euworld".to_string(), true)];
    assert_eq!(mesh_ops(&w, "h1", "#ride"), ops, "seed {seed}");
    assert_eq!(tree_ops(&w, "#ride"), ops, "seed {seed}");
    assert_eq!(
        chan(&w, "h1", "#ride").expect("#ride").created.wall_ms / 1000,
        ts - 100,
        "seed {seed}"
    );
    assert_eq!(
        w.p10_peer()
            .expect("peer")
            .mirror
            .channel("#ride")
            .expect("#ride")
            .ts,
        ts - 100,
        "seed {seed}"
    );
    w.trace_hash()
}

#[test]
fn p10_service_burst_join_net_riders() {
    service_burst_join_net_riders(32);
}

/// A service member's invite of a P10 user (`ServiceAct::Invite`): with its pseudo-user, a channel service (`+k`)
/// not on the channel, it reaches the tree as that pseudo-user's `I`, which ircu2's `ms_invite` takes from a channel
/// service (`ircd/m_invite.c:282`), and the P10 user joins past `+i`. The member's server-sourced act is refused when
/// submitted: `ms_invite` refuses an invite from a server.
fn service_invites_p10_user(seed: u64) -> [u8; 32] {
    use ircu3_core::event::ServiceAct;
    use ircu3_core::service::{Scope, ServiceGrant};
    use ircu3_core::state::UserModes;
    const BOT: SessionId = SessionId(0x5e_0001);
    let grant = ServiceGrant {
        nicks: vec!["Chanbot".into()],
        umodes: "k".into(),
        ..ServiceGrant::new("x", &[Scope::Pseudo, Scope::ChannelInvite])
    };
    let mut w = service_world(seed, grant);
    w.attach_p10_peer(peer());
    tree(&mut w);
    let carol = w.with_p10_peer(|p, now| p.add_user(None, &NewUser::plain("carol"), now));
    let alice = client(&mut w, "h3", "alice");
    send(&mut w, alice, "JOIN #closed");
    w.run_for_ms(100);
    send(&mut w, alice, "MODE #closed +i");
    inject(
        &mut w,
        "x",
        InjectOp::Introduce {
            account_id: 0,
            account_flags: 0,
            tls_fingerprint: None,
            session: BOT,
            nick: "Chanbot".into(),
            ident: "bot".into(),
            host: "services.simnet".into(),
            ip: "127.0.0.1".into(),
            realname: "channel service".into(),
            account: None,
            umodes: UserModes {
                chserv: true,
                ..UserModes::default()
            },
            tls: true,
            invisible: false,
            hydra: None,
        },
    );
    settle(&mut w, seed, "service invites: channel and bot");
    let ts = w
        .p10_peer()
        .expect("peer")
        .mirror
        .channel("#closed")
        .expect("#closed")
        .ts;
    let bot_n = w
        .p10_peer()
        .expect("peer")
        .user("Chanbot")
        .expect("Chanbot");
    // x is member 9: its P10 server is the gateway's numeric plus 9.
    assert_eq!(bot_n.server, sn(MESH_NUM + 9), "seed {seed}");
    let target = w
        .node("h1")
        .expect("h1")
        .state()
        .nicks
        .get("carol")
        .copied()
        .expect("carol on the mesh");
    let invites_since = |w: &World, mark: usize| -> Vec<String> {
        received_since(w, mark)
            .into_iter()
            .filter(|l| l.split(' ').nth(1) == Some("I"))
            .collect()
    };

    // The server's own act: refused when submitted (an invite comes from a user), so nothing for the mesh or the
    // tree.
    let mark = w.p10_peer().expect("peer").received.len();
    let r = w
        .inject(
            "x",
            InjectOp::ServiceAct {
                act: ServiceAct::Invite {
                    channel: "#closed".into(),
                    target,
                },
                by: None,
            },
        )
        .expect("x");
    settle(&mut w, seed, "service invites: server-sourced");
    assert!(
        matches!(
            w.inject_outcome(r),
            Some(ircu3_sim::InjectOutcome::Refused { reason })
                if reason == ircu3_node::node::SERVER_INVITE_REFUSED
        ),
        "seed {seed}: {:?}",
        w.inject_outcome(r)
    );
    assert!(
        !chan(&w, "h1", "#closed")
            .expect("#closed")
            .invites
            .contains(&target),
        "seed {seed}"
    );
    assert_eq!(invites_since(&w, mark), Vec::<String>::new(), "seed {seed}");
    assert!(!w.with_p10_peer(|p, now| p.join_checked(carol, "#closed", now)));

    // The pseudo-user's act: its `I`.
    let mark = w.p10_peer().expect("peer").received.len();
    inject(
        &mut w,
        "x",
        InjectOp::ServiceAct {
            act: ServiceAct::Invite {
                channel: "#closed".into(),
                target,
            },
            by: Some(BOT),
        },
    );
    settle(&mut w, seed, "service invites: pseudo-user");
    assert_eq!(
        invites_since(&w, mark),
        [format!("{bot_n} I carol #closed {ts}")],
        "seed {seed}"
    );
    assert!(w.with_p10_peer(|p, now| p.join_checked(carol, "#closed", now)));
    settle(&mut w, seed, "service invites: carol joined");
    assert_eq!(
        chan(&w, "h4", "#closed").expect("#closed").members.len(),
        2,
        "seed {seed}"
    );
    assert!(w.p10_peer().expect("peer").violations.is_empty());
    w.trace_hash()
}

#[test]
fn p10_service_invites_p10_user() {
    service_invites_p10_user(32);
}

#[test]
fn p10_services_opmode_reaches_the_tree() {
    services_opmode_reaches_the_tree(26);
}

/// Mesh-side operator changes reach the tree as the user's `M`: a client's own `OPER`, and a service member's
/// `OPMODE +o`/`-o` of a client (`ServiceAct::UserOpMode`).
fn mesh_opers_reach_the_tree(seed: u64) -> [u8; 32] {
    use ircu3_core::event::ServiceAct;
    use ircu3_core::p10::UserOpMode;
    use ircu3_core::service::{Scope, ServiceGrant};
    let mut w = service_world(
        seed,
        ServiceGrant {
            oper_classes: vec!["oper".into()],
            ..ServiceGrant::new("x", &[Scope::UserOpmode])
        },
    );
    w.attach_p10_peer(peer());
    tree(&mut w);
    let _fred = client(&mut w, "h3", "fred");
    settle(&mut w, seed, "mesh opers: linked");
    let mark = w.p10_peer().expect("peer").received.len();
    let _op = oper(&mut w, "h2", "op");
    settle(&mut w, seed, "mesh opers: OPER");
    let peer_umodes = |w: &World, nick: &str| {
        let p = w.p10_peer().expect("peer");
        p.mirror.users[&p.user(nick).expect("on the tree")]
            .umodes
            .clone()
    };
    assert!(
        peer_umodes(&w, "op").has('o'),
        "seed {seed}: {:?}",
        received_since(&w, mark)
    );
    let fred = w
        .node("h1")
        .expect("alive")
        .state()
        .users
        .iter()
        .find(|(_, u)| u.nick == "fred")
        .map(|(s, _)| *s)
        .expect("fred on the mesh");
    let fred_n = w.p10_peer().expect("peer").user("fred").expect("fred");
    for (mode, want, what) in [
        (UserOpMode::Oper, &["+o", "+wg"][..], "service +o"),
        (UserOpMode::Deoper, &["-o"][..], "service -o"),
    ] {
        let mark = w.p10_peer().expect("peer").received.len();
        inject(
            &mut w,
            "x",
            InjectOp::ServiceAct {
                act: ServiceAct::UserOpMode {
                    target: fred,
                    mode,
                    class: None,
                },
                by: None,
            },
        );
        settle(&mut w, seed, what);
        let lines = received_since(&w, mark);
        let modes: Vec<&String> = lines.iter().filter(|l| l.contains(" M fred")).collect();
        let want: Vec<String> = want
            .iter()
            .map(|m| format!("{fred_n} M fred :{m}"))
            .collect();
        assert_eq!(
            modes,
            want.iter().collect::<Vec<_>>(),
            "seed {seed}: {what}: {lines:?}"
        );
    }
    assert!(!peer_umodes(&w, "fred").has('o'), "seed {seed}");
    w.trace_hash()
}

#[test]
fn p10_mesh_opers_reach_the_tree() {
    mesh_opers_reach_the_tree(27);
}

#[test]
fn p10_mesh_kills_of_p10_users() {
    mesh_kills_of_p10_users(25);
}

/// A P10 user's `VERSION` of a member's P10 server is answered from that server with the version string the member
/// reports to the mesh, the one its own `351` shows (here another build's); of the mesh's server, with the gateway's.
#[test]
fn p10_version_of_a_member_shows_its_version() {
    let seed = 31;
    let mut w = world(seed, "h1");
    w.attach_p10_peer(peer());
    let x = tree(&mut w);
    w.set_version("h3", "ircu3-h3build").expect("a version");
    settle(&mut w, seed, "p10_version: linked");
    // The new version reaches the gateway with h3's next beacons.
    w.run_for_ms(3_000);
    let gateway = w.node("h1").expect("h1").version().map(|v| v.to_string());
    assert_eq!(gateway.as_deref(), Some(ircu3_version::VERSION));
    for (target, want) in [
        (
            member_numeric("h3"),
            format!("{} 351 {x} ircu3-h3build.0 ", member_numeric("h3")),
        ),
        (
            member_numeric("h2"),
            format!(
                "{} 351 {x} {}.0 ",
                member_numeric("h2"),
                ircu3_version::VERSION
            ),
        ),
        (
            sn(MESH_NUM),
            format!("{} 351 {x} {}.0 ", sn(MESH_NUM), ircu3_version::VERSION),
        ),
    ] {
        let mark = w.p10_peer().expect("peer").received.len();
        w.with_p10_peer(|p, _| p.send_raw(&format!("{x} V :{target}")));
        w.run_for_ms(500);
        let answer = received_since(&w, mark);
        assert!(
            answer.iter().any(|l| l.starts_with(&want)),
            "seed {seed}: {want:?} in {answer:?}"
        );
    }
}
