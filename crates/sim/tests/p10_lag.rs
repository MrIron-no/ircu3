//! The P10 gateway under link lag, jitter, loss and minutes-long attacks (`World::impair`, `World::blackhole`,
//! `World::set_p10_lag`), over the topology of `p10.rs`: h1 the gateway, linked to the hubs h2 and h3, and h4 hanging
//! off h2 and h3; the scripted ircu2 tree (hub, leaf, services with `X`) linked to h1.
//!
//! Lag below the reachability timeout must not cost the P10 link: the gateway's hub lease holds, the link stays up
//! (no SQUIT, no relink), and services' acts (`OPMODE`, `KILL`, `GLINE`), WHOIS idle forwarding and the tree's
//! messages all work, only later. An attack lasting minutes on the gateway closes the link within the hub lease and
//! keeps it closed while it lasts (no flapping); afterwards the gateway links once and both sides burst. Throughout,
//! at most one node holds the link (the world's oracle) and the mesh and the tree converge (`settle`).

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{self, NetConfig, NetRole};
use ircu3_core::p10::P10Config;
use ircu3_core::rules;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_node::io::{Input, Output, RequestId};
use ircu3_node::node::P10LinkGate;
use ircu3_p10::base64::{ClientNumeric, ServerNumeric};
use ircu3_p10::parse::{ChanMode, ChanModeChange, Source};
use ircu3_sim::net::{Impairment, ramped_triangle_ms};
use ircu3_sim::p10peer::{NewUser, SimP10Peer, p10_failures};
use ircu3_sim::{
    BOOT_MS, SimNodeSpec, World, WorldOptions, mesh_failures, network_config, seed_range_capped,
};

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

/// The world with signed config 1 naming h1 the gateway.
fn world(seed: u64) -> World {
    let net = network_config(&members(), &links());
    let specs = members()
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
    let mut w = World::with_options(seed, specs, links(), WorldOptions::default());
    w.run_for_ms(BOOT_MS + 4_000);
    let mut c: NetConfig = w
        .node("h1")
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
    let request = RequestId((1 << 40) + 1);
    w.input(
        "h1",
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
            .any(|o| matches!(o, Output::Created { .. }))
    );
    w
}

fn sn(v: u16) -> ServerNumeric {
    ServerNumeric::new(v).expect("numeric")
}

/// The tree: the hub, a leaf and services (`+s`, U:lined) with `X`; returns `X`.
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

fn send(w: &mut World, c: ConnId, line: &str) {
    w.client_send(c, format!("{line}\r\n").as_bytes());
}

/// The lines `c` received, answering `PING`s as a live client does.
fn take(w: &mut World, c: ConnId) -> Vec<String> {
    let lines = w.client_take_lines(c);
    for l in &lines {
        if let Some(arg) = l.strip_prefix("PING ") {
            send(w, c, &format!("PONG {arg}"));
        }
    }
    lines
}

/// A registered client `nick` on `node` (waits up to `ms` for its welcome).
fn client(w: &mut World, node: &str, nick: &str) -> ConnId {
    let c = w.client_open(node);
    send(
        w,
        c,
        &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
    );
    w.run_for_ms(200);
    let lines = w.client_take_lines(c);
    assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
    c
}

/// Runs until the mesh and the P10 oracle hold and the link is registered (panics after 90 s).
#[track_caller]
fn settle(w: &mut World, what: &str) {
    let mut last = Vec::new();
    for _ in 0..180 {
        w.run_for_ms(500);
        let v = w.p10_link_violations();
        assert!(v.is_empty(), "{what}: two P10 links: {v:?}");
        // A long split under heavy loss (held down by flap damping meanwhile) may heal by adopting a snapshot.
        let mut f: Vec<String> = mesh_failures(w)
            .into_iter()
            .filter(|f| !f.contains("adoptions = ") && !f.contains("snapshots_loaded = "))
            .collect();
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
    panic!("{what}: never settled: {last:#?}");
}

fn has_nick(w: &World, node: &str, nick: &str) -> bool {
    w.node(node)
        .is_some_and(|n| n.state().nicks.contains_key(&rules::casefold_rfc1459(nick)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    /// Every mesh link 300-800 ms, the P10 link 550 ms.
    A,
    /// 1.5 s on everything the gateway sends to the hubs.
    B,
    /// 1.5 s each way on every link of the gateway (a round trip of 3 s to each hub).
    B2,
    /// Every link of hub h2 oscillating 1-3 s in 250 ms steps.
    C,
    /// Every mesh link 400 ms with 5% loss, the P10 link 400 ms.
    D,
}

fn apply(w: &mut World, p: Profile, t_ms: u64) {
    let lag = |base_ms, jitter_ms, loss_pct| Impairment {
        delay_ms: base_ms,
        jitter_ms,
        loss_pct,
        ..Impairment::default()
    };
    match p {
        Profile::A if t_ms == 0 => {
            for (a, b) in links() {
                w.impair_link(&a, &b, lag(300, 500, 0));
            }
            w.set_p10_lag(550);
        }
        Profile::B if t_ms == 0 => {
            for hub in ["h2", "h3"] {
                w.impair("h1", hub, lag(1_500, 0, 0));
            }
        }
        Profile::B2 if t_ms == 0 => w.impair_node("h1", lag(1_500, 0, 0)),
        Profile::C if t_ms.is_multiple_of(500) => {
            // Up to 1 s, then a triangle wave 1 s -> 3 s -> 1 s, one 250 ms step per beacon interval.
            let base_ms = ramped_triangle_ms(t_ms, 1_000, 3_000, 250, 500);
            w.impair_node(
                "h2",
                Impairment {
                    delay_ms: base_ms,
                    jitter_ms: 0,
                    loss_pct: 0,
                    ..Impairment::default()
                },
            );
        }
        Profile::D if t_ms == 0 => {
            for (a, b) in links() {
                w.impair_link(&a, &b, lag(400, 0, 5));
            }
            w.set_p10_lag(400);
        }
        _ => {}
    }
}

fn clear(w: &mut World) {
    w.clear_impairments();
    w.set_p10_lag(0);
}

/// What one run measured.
#[derive(Debug, Default)]
struct Report {
    /// Link drops while the profile ran (the link was up at the start).
    drops: u32,
    /// Times (ms after it was issued) until each act showed on every node.
    opmode_ms: Option<u64>,
    kill_ms: Option<u64>,
    gline_ms: Option<u64>,
    /// A mesh client's channel message reaching the tree, and a tree message reaching the mesh client (ms).
    to_tree_ms: Option<u64>,
    from_tree_ms: Option<u64>,
    /// A P10 WHOIS of a mesh client got its answer (ms), with the idle line.
    whois_ms: Option<u64>,
}

/// Runs `ms` in 50 ms steps under `p` (from `*t`), counting link drops, calling `each` after every step.
fn run(
    w: &mut World,
    p: Profile,
    t: &mut u64,
    ms: u64,
    drops: &mut u32,
    mut each: impl FnMut(&mut World, u64),
) {
    let end = *t + ms;
    let mut linked = w.p10_linked_node().is_some();
    while *t < end {
        apply(w, p, *t);
        w.run_for_ms(50);
        *t += 50;
        let now = w.p10_linked_node().is_some();
        if linked && !now {
            *drops += 1;
        }
        linked = now;
        each(w, *t);
    }
}

/// The gateway under lag profile `p`: a linked tree with services, alice on h2 and bob on h4 in `#c` with a P10
/// user carol. Under the profile: services `OPMODE #c +m`, a services `KILL` of bob, a `GLINE` on a mesh client's
/// address, channel messages both ways and a P10 `WHOIS` of alice. The link must stay up throughout and every act
/// must take effect; afterwards the mesh and the tree converge.
fn under(seed: u64, p: Profile) -> Report {
    let what = format!("p10 {p:?} seed {seed}");
    let mut w = world(seed);
    w.attach_p10_peer(SimP10Peer::new(HUB, HUB_NUM, MESH, MESH_NUM, PASSWORD));
    let x = tree(&mut w);
    let alice = client(&mut w, "h2", "alice");
    let bob = client(&mut w, "h4", "bob");
    let gl = client(&mut w, "h3", "victim");
    send(&mut w, alice, "JOIN #c");
    send(&mut w, bob, "JOIN #c");
    let carol = w.with_p10_peer(|p, now| {
        let carol = p.add_user(None, &NewUser::plain("carol"), now);
        p.join(carol, "#c", now);
        carol
    });
    settle(&mut w, &format!("{what}: linked"));
    let links_before = w.p10_peer().expect("peer").links;
    let mut r = Report::default();
    let mut drops = 0;
    let mut t = 0;
    run(&mut w, p, &mut t, 5_000, &mut drops, |_, _| {});
    // Under D a retransmission stall may have lapsed the gateway's hub lease and closed the link: the acts below
    // start once it is back (bob on the tree again).
    let mut waited = 0;
    while waited < 60_000
        && !w
            .p10_peer()
            .is_some_and(|peer| peer.registered() && peer.user("bob").is_some())
    {
        run(&mut w, p, &mut t, 50, &mut drops, |_, _| {});
        waited += 50;
    }
    let svc = sn(SERVICES_NUM);
    let (bob_n, victim_ip) = {
        let peer = w.p10_peer().expect("peer");
        (
            peer.user("bob").expect("bob on the tree"),
            ircu3_sim::sim_client_ip(gl),
        )
    };
    let alice_n = w.p10_peer().expect("peer").user("alice").expect("alice");
    take(&mut w, alice);
    let start = t;
    w.with_p10_peer(|p, now| {
        p.opmode(
            Source::Server(svc),
            "#c",
            vec![ChanModeChange {
                add: true,
                mode: ChanMode::Flag('m'),
            }],
            now,
        );
        p.kill(Source::Server(svc), bob_n, "services kill", now);
        p.gline(
            Source::Server(svc),
            &format!("*@{victim_ip}"),
            true,
            3_600,
            now,
            "lag test",
            now,
        );
        p.privmsg(x, "#c", "from the tree", false);
        p.send_raw(&format!("{carol} W {} :alice", sn(MESH_NUM)));
    });
    send(&mut w, alice, "PRIVMSG #c :from the mesh");
    let before = w.p10_peer().expect("peer").received.len();
    let mut alice_lines = Vec::new();
    run(&mut w, p, &mut t, 30_000, &mut drops, |w, t| {
        let el = t - start;
        alice_lines.extend(take(w, alice));
        let all = |f: &dyn Fn(&World, &str) -> bool| NODES.iter().all(|n| f(w, n));
        if r.opmode_ms.is_none()
            && all(&|w: &World, n: &str| {
                w.node(n).is_some_and(|n| {
                    n.state()
                        .channels
                        .get("#c")
                        .is_some_and(|c| c.modes.moderated)
                })
            })
        {
            r.opmode_ms = Some(el);
        }
        if r.kill_ms.is_none() && all(&|w: &World, n: &str| !has_nick(w, n, "bob")) {
            r.kill_ms = Some(el);
        }
        if r.gline_ms.is_none()
            && w.client_closed(gl).is_some()
            && all(&|w: &World, n: &str| !has_nick(w, n, "victim"))
        {
            r.gline_ms = Some(el);
        }
        if r.from_tree_ms.is_none()
            && alice_lines
                .iter()
                .any(|l| l.ends_with("PRIVMSG #c :from the tree"))
        {
            r.from_tree_ms = Some(el);
        }
        let peer = w.p10_peer().expect("peer");
        if r.to_tree_ms.is_none()
            && peer
                .messages()
                .iter()
                .any(|(f, tg, tx)| *f == alice_n.to_string() && tg == "#c" && tx == "from the mesh")
        {
            r.to_tree_ms = Some(el);
        }
        if r.whois_ms.is_none()
            && peer.received[before.min(peer.received.len())..]
                .iter()
                .any(|l| l.contains(&format!(" 318 {carol} alice ")))
        {
            r.whois_ms = Some(el);
        }
    });
    let whois: Vec<String> = w.p10_peer().expect("peer").received[before..]
        .iter()
        .filter(|l| l.contains(&format!(" {carol} alice")))
        .cloned()
        .collect();
    r.drops = drops;
    clear(&mut w);
    settle(&mut w, &format!("{what}: after"));
    let links_after = w.p10_peer().expect("peer").links;
    eprintln!("{what}: {r:?}, links {links_before} -> {links_after}");
    if p == Profile::D {
        // At 5% loss two losses in a row stall a direction for 2.8 s (400 ms, then retransmissions after 800 and
        // 1600 ms), longer than the reachability timeout: the hub lease may lapse, and the link with it, now and
        // then (in about one run in eight, twice in some); it comes back each time. Bounded, not prevented.
        assert!(r.drops <= 3, "{what}: the P10 link flapped: {r:?}");
    } else {
        assert_eq!(r.drops, 0, "{what}: the P10 link dropped under lag: {r:?}");
        assert_eq!(links_after, links_before, "{what}: relinked");
    }
    for (name, v) in [
        ("opmode", r.opmode_ms),
        ("kill", r.kill_ms),
        ("gline", r.gline_ms),
        ("to tree", r.to_tree_ms),
        ("from tree", r.from_tree_ms),
        ("whois", r.whois_ms),
    ] {
        assert!(v.is_some(), "{what}: {name} never took effect: {r:?}");
    }
    assert!(
        whois
            .iter()
            .any(|l| l.starts_with(&format!("{} 317 {carol} alice ", sn(MESH_NUM)))),
        "{what}: no idle line: {whois:?}"
    );
    r
}

/// What [`stability`] measured.
#[derive(Debug, Default)]
struct Stability {
    /// Link drops, and the time without a link (ms).
    drops: u32,
    down_ms: u64,
    /// Per drop: when (ms into the run), the gate's reason, and whether the network explains it
    /// ([`network_lapse`]).
    why: Vec<(u64, String, bool)>,
}

impl Stability {
    /// Drops the network does not explain.
    fn unexplained(&self) -> usize {
        self.why.iter().filter(|(_, _, net)| !net).count()
    }
}

/// The gateway's hubs, the members its lease rests on.
const GATEWAY_HUBS: [&str; 2] = ["h2", "h3"];

/// Whether the network alone lapsed the gateway's hub lease at `end_ns` (where it ended), from the sends the world
/// recorded ([`World::record_sends`]). The lease ran from the latest beacon a hub confirmed; it lapsed because none
/// sent within `hydra_lease_ms` before `end_ns` was confirmed by then. The network explains that when no hub could
/// have: for each such beacon (a send of the gateway to both hubs at the same instant; the gateway beacons at the
/// heartbeat here) and each hub, the beacon reached the hub, and the earliest echo the hub could send back at once
/// reached the gateway, only after `end_ns`. The echo's earliest arrival is the later of its base delay and the
/// arrival of what the hub had sent before it: the stream is FIFO, so a lost segment (TCP retransmits it after a
/// timeout that doubles with each repeated loss) holds back everything behind it.
fn network_lapse(w: &World, end_ns: u64) -> bool {
    let lease_ns = ircu3_node::config::DEFAULT_HYDRA_LEASE_MS * 1_000_000;
    let start_ns = end_ns.saturating_sub(lease_ns);
    let out: Vec<&[(u64, u64)]> = GATEWAY_HUBS.iter().map(|h| w.sends("h1", h)).collect();
    let beacons: Vec<u64> = out[0]
        .iter()
        .map(|&(sent, _)| sent)
        .filter(|&s| s > start_ns && s <= end_ns && out[1].iter().any(|&(o, _)| o == s))
        .collect();
    let confirmable = |hub: &str, out: &[(u64, u64)], s: u64| {
        let reached = out
            .iter()
            .filter(|&&(sent, _)| sent == s)
            .map(|&(_, arrived)| arrived)
            .min()
            .expect("sent");
        let base_ns = w.impairment(hub, "h1").delay_ms * 1_000_000;
        let behind = w
            .sends(hub, "h1")
            .iter()
            .take_while(|&&(sent, _)| sent <= reached)
            .map(|&(_, arrived)| arrived)
            .max()
            .unwrap_or(0);
        (reached + base_ns).max(behind) <= end_ns
    };
    !beacons.is_empty()
        && beacons.iter().all(|&s| {
            GATEWAY_HUBS
                .iter()
                .zip(&out)
                .all(|(hub, out)| !confirmable(hub, out, s))
        })
}

/// Link stability under `p` for `ms`.
fn stability(seed: u64, p: Profile, ms: u64) -> Stability {
    let mut w = world(seed);
    w.attach_p10_peer(SimP10Peer::new(HUB, HUB_NUM, MESH, MESH_NUM, PASSWORD));
    tree(&mut w);
    settle(&mut w, &format!("stability {p:?} seed {seed}: linked"));
    w.record_sends();
    let mut r = Stability::default();
    let mut linked = true;
    // The hub lease's end as of the step before.
    let mut lease_end = None;
    let mut t = 0;
    while t < ms {
        apply(&mut w, p, t);
        w.run_for_ms(50);
        t += 50;
        let now = w.p10_linked_node().is_some();
        if !now {
            r.down_ms += 50;
        }
        let h1 = w.node("h1").expect("alive");
        let end = h1.hydra_lease_until(w.now());
        if linked && !now {
            r.drops += 1;
            let gate = h1.p10_link_gate(w.now());
            // A lapsed lease (`NoHub`, or `LeaseSettling` when an echo in the same step renewed it already: then it
            // ended where it stood the step before).
            let lapsed = matches!(gate, P10LinkGate::NoHub | P10LinkGate::LeaseSettling);
            let ended = end
                .filter(|&e| e <= w.now().mono_ns)
                .or(lease_end)
                .filter(|&e| lapsed && e <= w.now().mono_ns);
            let net = ended.is_some_and(|e| network_lapse(&w, e));
            r.why.push((t, format!("{gate:?}"), net));
        }
        lease_end = end;
        linked = now;
    }
    r
}

#[test]
fn p10_gateway_under_lag_profiles_a_to_d() {
    for seed in seed_range_capped(2) {
        for p in [Profile::A, Profile::B, Profile::C, Profile::D] {
            under(seed, p);
        }
    }
}

/// Regression: on a quiet network every member goes over to the idle beacon interval after 30 s. A hub that did so
/// echoed the gateway's last heartbeat-interval beacons only every 2 s, so with a round trip above about a second the
/// hub lease lapsed and the gateway dropped its P10 link, about every 35 s (each time the relink's burst woke the
/// mesh up and it went idle again). Hubs now echo the gateway's beacons at once (`Frame::Echo`), whatever interval
/// they beacon at themselves: two quiet minutes under profiles A to C keep the link up.
///
/// D loses 5% of transmissions. A lost segment arrives only after a retransmission timeout (about 0.8 s on its 400 ms
/// path, doubling with each repeated loss) and holds back everything sent after it on that link. When such stalls
/// hold up the round trip to both hubs at once past what the lease covers (one segment lost twice in a row takes
/// about 3 s alone), no confirmation reaches the gateway within the hub lease and it closes the link, as the lease
/// requires (docs/gateway.md, "Lag"). Under D the link may drop, but only then ([`network_lapse`]).
#[test]
fn p10_link_stays_up_on_a_quiet_lagged_network() {
    for seed in seed_range_capped(2) {
        for p in [Profile::A, Profile::B, Profile::C, Profile::D] {
            quiet(seed, p);
        }
    }
}

/// [`p10_link_stays_up_on_a_quiet_lagged_network`] for one seed and profile.
fn quiet(seed: u64, p: Profile) {
    let r = stability(seed, p, 120_000);
    eprintln!("quiet {p:?} seed {seed}: {r:?}");
    if p == Profile::D {
        assert_eq!(
            r.unexplained(),
            0,
            "{p:?} seed {seed}: the link dropped while a hub could have confirmed the gateway: {r:?}"
        );
    } else {
        assert_eq!(r.drops, 0, "{p:?} seed {seed}: the link dropped: {r:?}");
    }
}

/// A quiet run under D in which retransmission stalls hold up the round trip to both hubs at once and the hub lease
/// lapses: the drop is the network's.
#[test]
fn p10_link_drop_under_loss_follows_stalls_to_every_hub() {
    quiet(26, Profile::D);
}

/// A round trip of 3 s between the gateway and every hub (B2, under the reachability timeout one way) is beyond what
/// the hub lease covers: even an immediate echo arrives 3 s after the beacon it confirms, when the lease from that
/// beacon (`hydra_lease_ms`, 3 s from its send time) ends. The link closes within the lease and stays closed while
/// the gateway beacons at the heartbeat. The lease holds again only while the gateway is idle (its idle beacons are
/// good for longer), and the link opens once that has lasted `p10_lease_stable_ms` (15 s); the relink's burst ends
/// it: a relink about every 51 s (every 37 s before the settle time), each one a `SQUIT` and a burst for the tree.
/// Measured, not wanted; such a path needs a longer `hydra_lease_ms` (and `partition_settle_ms` to match).
#[test]
fn p10_gateway_behind_a_three_second_round_trip() {
    for seed in seed_range_capped(1) {
        let r = stability(seed, Profile::B2, 120_000);
        eprintln!("B2 seed {seed}: {r:?}");
        assert!(r.down_ms > 90_000, "seed {seed}: {r:?}");
        assert!(r.drops <= 5, "seed {seed}: {r:?}");
    }
}

/// What a minutes-long attack does to every link of the gateway, both ways (or to the P10 link).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attack {
    /// Nothing gets through until it ends.
    Blackhole,
    /// Every byte takes this long (ms).
    Latency(u64),
    /// Loss per transmission (percent), on top of 100 ms.
    Loss(u8),
}

fn neighbours(node: &str) -> Vec<String> {
    links()
        .into_iter()
        .filter_map(|(a, b)| {
            if a == node {
                Some(b)
            } else if b == node {
                Some(a)
            } else {
                None
            }
        })
        .collect()
}

fn attack_start(w: &mut World, node: &str, a: Attack) {
    match a {
        Attack::Blackhole => {
            for n in neighbours(node) {
                w.blackhole(node, &n);
                w.blackhole(&n, node);
            }
        }
        Attack::Latency(ms) => w.impair_node(
            node,
            Impairment {
                delay_ms: ms,
                jitter_ms: 0,
                loss_pct: 0,
                ..Impairment::default()
            },
        ),
        Attack::Loss(pct) => w.impair_node(
            node,
            Impairment {
                delay_ms: 100,
                jitter_ms: 0,
                loss_pct: pct,
                ..Impairment::default()
            },
        ),
    }
}

fn attack_end(w: &mut World, node: &str) {
    for n in neighbours(node) {
        w.release_blackhole(node, &n);
        w.release_blackhole(&n, node);
    }
    w.impair_node(node, Impairment::default());
}

#[derive(Debug, Default)]
struct AttackReport {
    /// When the link closed (ms after the attack started), and how often it came up and went down again during the
    /// attack.
    closed_ms: Option<u64>,
    relinks: u32,
    /// After the attack: ms until the link was registered again, and until the mesh and the tree converged.
    relinked_ms: Option<u64>,
    /// The largest event log and archive on any node during the attack.
    log_len: u64,
    archive_len: u64,
}

/// An attack on `target` for `minutes`: alice on h2 and bob on h4, a services `GLINE` issued on the tree while the
/// attack lasts, and an operator-free `KILL` from services of alice before it. An attack on the gateway closes the
/// link within the hub lease (or, at heavy loss, when the lease first lapses) and keeps it closed, with at most a few
/// relinks while beacons still trickle through (the host's dial backoff damps those further); one on hub h2 changes
/// nothing (h3 confirms the gateway). After the attack the gateway links once more and both sides converge; the
/// G-line issued meanwhile reaches the mesh with the tree's burst and the victim on h3 is gone.
fn attack(seed: u64, target: &str, a: Attack, minutes: u64) -> AttackReport {
    let what = format!("p10 attack {a:?} on {target} seed {seed}");
    let mut w = world(seed);
    w.attach_p10_peer(SimP10Peer::new(HUB, HUB_NUM, MESH, MESH_NUM, PASSWORD));
    tree(&mut w);
    let alice = client(&mut w, "h2", "alice");
    let bob = client(&mut w, "h4", "bob");
    let victim = client(&mut w, "h3", "victim");
    send(&mut w, alice, "JOIN #c");
    send(&mut w, bob, "JOIN #c");
    settle(&mut w, &format!("{what}: linked"));
    let links_before = w.p10_peer().expect("peer").links;
    let victim_ip = ircu3_sim::sim_client_ip(victim);
    let mut r = AttackReport::default();
    attack_start(&mut w, target, a);
    let mut linked = true;
    let mut t = 0;
    // ircd's dial backoff (`runtime/p10.rs` `P10Backoff`), which the simulated host does not model: after a link ends
    // the next dial waits 1 s, doubling up to `connect_freq` (300 s), reset only by a link that stayed up 60 s.
    let (mut backoff, mut redial_at, mut up_since) = (1_000, None, 0);
    while t < minutes * 60_000 {
        w.run_for_ms(50);
        t += 50;
        for c in [alice, bob, victim] {
            if w.client_closed(c).is_none() {
                take(&mut w, c);
            }
        }
        let now = w.p10_linked_node().is_some();
        if linked && !now {
            if r.closed_ms.is_none() {
                r.closed_ms = Some(t);
            }
            if t - up_since > 60_000 {
                backoff = 1_000;
            }
            w.p10_set_enabled(false);
            redial_at = Some(t + backoff);
            backoff = (backoff * 2).min(300_000);
        } else if !linked && now {
            r.relinks += 1;
            up_since = t;
        }
        if redial_at.is_some_and(|at| t >= at) {
            redial_at = None;
            w.p10_set_enabled(true);
        }
        linked = now;
        if t == 60_000 {
            w.with_p10_peer(|p, now| {
                p.gline(
                    Source::Server(sn(SERVICES_NUM)),
                    &format!("*@{victim_ip}"),
                    true,
                    3_600,
                    now,
                    "issued during the attack",
                    now,
                );
            });
        }
        if t.is_multiple_of(5_000) {
            for n in NODES {
                if let Some(s) = w.snapshot(n) {
                    r.log_len = r.log_len.max(s.log_len);
                    r.archive_len = r.archive_len.max(s.archive_len);
                }
            }
        }
    }
    attack_end(&mut w, target);
    w.p10_set_enabled(true);
    let end = w.now().mono_ns / 1_000_000;
    // Links that kept failing during the attack may stay held down by flap damping for a while after it
    // (`FLAP_HOLD_MAX_MS` at most).
    let mut waited = 0;
    while waited < ircu3_node::node::FLAP_HOLD_MAX_MS
        && !NODES.iter().all(|n| {
            w.node(n)
                .is_some_and(|node| node.visible().len() == NODES.len())
        })
    {
        w.run_for_ms(50);
        waited += 50;
        for c in [alice, bob] {
            take(&mut w, c);
        }
        if r.relinked_ms.is_none() && w.p10_peer().expect("peer").registered() {
            r.relinked_ms = Some(w.now().mono_ns / 1_000_000 - end);
        }
    }
    for _ in 0..1_200 {
        w.run_for_ms(50);
        for c in [alice, bob] {
            take(&mut w, c);
        }
        if r.relinked_ms.is_none() && w.p10_peer().expect("peer").registered() {
            r.relinked_ms = Some(w.now().mono_ns / 1_000_000 - end);
        }
    }
    settle(&mut w, &format!("{what}: after"));
    eprintln!(
        "{what}: {r:?}, links {links_before} -> {}",
        w.p10_peer().expect("peer").links
    );
    let lease = w.node("h1").expect("alive").config().hydra_lease_ms;
    assert!(
        r.log_len < 20_000 && r.archive_len < 20_000,
        "{what}: {r:?}"
    );
    assert!(
        w.client_closed(victim).is_some() && NODES.iter().all(|n| !has_nick(&w, n, "victim")),
        "{what}: the G-line issued during the attack did not converge"
    );
    assert!(w.client_closed(alice).is_none() && w.client_closed(bob).is_none());
    if target == "h1" {
        match a {
            Attack::Loss(_) => {
                // Beacons still trickle through: the lease comes and goes, and each time it holds the gateway
                // links again (the dial backoff spaces those out). Bounded, not prevented.
                assert!(r.relinks <= 8, "{what}: flapped: {r:?}");
            }
            _ => {
                let closed = r
                    .closed_ms
                    .unwrap_or_else(|| panic!("{what}: never closed"));
                assert!(closed <= lease + 500, "{what}: closed after {closed} ms");
                assert_eq!(r.relinks, 0, "{what}: flapped: {r:?}");
            }
        }
    } else {
        assert!(
            r.closed_ms.is_none() && r.relinks == 0,
            "{what}: the link dropped: {r:?}"
        );
    }
    r
}

#[test]
fn p10_gateway_under_minutes_long_attacks() {
    for seed in seed_range_capped(1) {
        for (target, a) in [
            ("h1", Attack::Blackhole),
            ("h1", Attack::Latency(60_000)),
            ("h1", Attack::Latency(30_000)),
            ("h1", Attack::Loss(40)),
            ("h1", Attack::Loss(20)),
            ("h2", Attack::Blackhole),
            ("h2", Attack::Loss(50)),
        ] {
            attack(seed, target, a, 3);
        }
    }
}

/// The lines with P10 token `token` (`Q`: a quit, `SQ`: a squit) the tree received from the mesh since `from` (an
/// index into `received`).
fn p10_lines(w: &World, from: usize, token: &str) -> Vec<String> {
    let peer = w.p10_peer().expect("peer");
    peer.received[from..]
        .iter()
        .filter(|l| l.split(' ').nth(1) == Some(token))
        .cloned()
        .collect()
}

/// Server h4 (alice's) is cut off or lagging for less than the stage 2 timer: the mesh holds it in a soft split,
/// and the P10 projection, which follows the state, shows the tree nothing (no `Q`, no `SQ`). Past the timer (a
/// 200 s black hole) the tree sees h4's server squit once, taking alice with it (no `Q`).
#[test]
fn p10_sees_a_soft_split_only_at_stage_2() {
    let stage2 = 2 * ircu3_node::config::DEFAULT_PING_FREQ_MS;
    for seed in seed_range_capped(1) {
        for (name, a, ms) in [
            ("stall 2.5 s", Attack::Blackhole, 2_500),
            ("black hole 60 s", Attack::Blackhole, 60_000),
            ("35% loss 120 s", Attack::Loss(35), 120_000),
            ("5 s latency 60 s", Attack::Latency(5_000), 60_000),
            ("black hole 200 s", Attack::Blackhole, 200_000),
        ] {
            let what = format!("seed {seed} h4 {name}");
            let mut w = world(seed);
            w.attach_p10_peer(SimP10Peer::new(HUB, HUB_NUM, MESH, MESH_NUM, PASSWORD));
            tree(&mut w);
            let alice = client(&mut w, "h4", "alice");
            send(&mut w, alice, "JOIN #c");
            settle(&mut w, &format!("{what}: linked"));
            let from = w.p10_peer().expect("peer").received.len();
            attack_start(&mut w, "h4", a);
            let mut t = 0;
            while t < ms {
                w.run_for_ms(500);
                t += 500;
                if w.client_closed(alice).is_none() {
                    take(&mut w, alice);
                }
            }
            attack_end(&mut w, "h4");
            settle(&mut w, &format!("{what}: after"));
            let quits = p10_lines(&w, from, "Q");
            let squits = p10_lines(&w, from, "SQ");
            assert!(quits.is_empty(), "{what}: the tree saw {quits:?}");
            if ms > stage2 {
                assert_eq!(squits.len(), 1, "{what}: {squits:?}");
                assert!(squits[0].contains(" h4."), "{what}: {squits:?}");
            } else {
                assert!(squits.is_empty(), "{what}: the tree saw {squits:?}");
            }
            assert!(has_nick(&w, "h1", "alice"), "{what}");
        }
    }
}

/// A hub lease that lapses for a moment (the gateway's links stall for 4 s, longer than the 3 s lease) closes the P10
/// link, and the gateway links again only once the lease has held for `p10_lease_stable_secs` (15 s), not as soon
/// as it is back: a lease that comes and goes does not turn into a relink each time.
#[test]
fn the_gateway_waits_for_a_settled_lease_before_it_relinks() {
    for seed in seed_range_capped(2) {
        let what = format!("seed {seed}");
        let mut w = world(seed);
        w.attach_p10_peer(SimP10Peer::new(HUB, HUB_NUM, MESH, MESH_NUM, PASSWORD));
        tree(&mut w);
        settle(&mut w, &format!("{what}: linked"));
        let links = w.p10_peer().expect("peer").links;
        attack_start(&mut w, "h1", Attack::Blackhole);
        let mut closed = None;
        let mut t = 0;
        while t < 4_000 {
            w.run_for_ms(50);
            t += 50;
            if closed.is_none() && w.p10_linked_node().is_none() {
                closed = Some(t);
            }
        }
        attack_end(&mut w, "h1");
        let closed = closed.unwrap_or_else(|| panic!("{what}: the link stayed up"));
        let mut relinked = None;
        while t < 60_000 && relinked.is_none() {
            w.run_for_ms(50);
            t += 50;
            if w.p10_peer().expect("peer").links > links {
                relinked = Some(t);
            }
        }
        let relinked = relinked.unwrap_or_else(|| panic!("{what}: never relinked"));
        eprintln!(
            "{what}: closed at {closed} ms, hole ended at 4000 ms, relinked at {relinked} ms"
        );
        assert!(
            relinked >= 4_000 + 15_000,
            "{what}: relinked {relinked} ms after the start, within 15 s of the lease's return"
        );
        settle(&mut w, &format!("{what}: after"));
    }
}
