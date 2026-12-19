//! A member started on an older `network.toml` than the signed config the network runs: the file lists members the
//! signed config removed and lacks one it added. It still joins, adopts the signed config and is visible, and it
//! does not go back to the file afterwards.

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{self, NetConfig};
use ircu3_node::config::{NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{Input, Output, Phase, RequestId};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, network_config, seed_range_capped};

const SECRET: [u8; 32] = [7; 32];
const PROPOSAL: RequestId = RequestId(1 << 40);

/// Hubs a, b, c (1-3), leaf e (5, a member the old file lacks) and the late member g (6), as the running network's
/// file.
fn current_members() -> Vec<(String, ServerId)> {
    [("a", 1), ("b", 2), ("c", 3), ("e", 5), ("g", 6)]
        .iter()
        .map(|(n, i)| (n.to_string(), ServerId(*i)))
        .collect()
}

fn current_links() -> Vec<(String, String)> {
    [
        ("a", "b"),
        ("a", "c"),
        ("b", "c"),
        ("a", "e"),
        ("b", "e"),
        ("a", "g"),
        ("b", "g"),
    ]
    .iter()
    .map(|(x, y)| (x.to_string(), y.to_string()))
    .collect()
}

fn roles(net: &mut NetworkConfig) {
    for m in &mut net.members {
        m.role = match m.name.as_str() {
            // g stands for the gateway: a zero-vote member like a leaf (the P10 border plays no part here).
            "e" | "g" | "y" => Role::Leaf,
            _ => Role::Hub,
        };
    }
}

fn current_network() -> NetworkConfig {
    let mut net = network_config(&current_members(), &current_links());
    roles(&mut net);
    net
}

/// The gateway's older file: hub x (4) and leaf y (7) that the signed config dropped, and no e.
fn old_network() -> NetworkConfig {
    let members: Vec<(String, ServerId)> =
        [("a", 1), ("b", 2), ("c", 3), ("x", 4), ("g", 6), ("y", 7)]
            .iter()
            .map(|(n, i)| (n.to_string(), ServerId(*i)))
            .collect();
    let links: Vec<(String, String)> = [
        ("a", "b"),
        ("a", "c"),
        ("b", "c"),
        ("a", "x"),
        ("b", "x"),
        ("c", "x"),
        ("a", "g"),
        ("b", "g"),
        ("x", "y"),
    ]
    .iter()
    .map(|(x, y)| (x.to_string(), y.to_string()))
    .collect();
    let mut net = network_config(&members, &links);
    roles(&mut net);
    net
}

fn node_config(name: &str, id: u32, net: NetworkConfig) -> NodeConfig {
    let mut config = NodeConfig::with_defaults(name, ServerId(id), net);
    config.admin_key = Some(netconfig::public_key(&SECRET));
    config
}

fn specs() -> Vec<SimNodeSpec> {
    current_members()
        .iter()
        .map(|(name, id)| SimNodeSpec {
            name: name.clone(),
            config: node_config(name, id.0, current_network()),
        })
        .collect()
}

fn signed_v1() -> NetConfig {
    current_network().to_net_config(1, netconfig::public_key(&SECRET))
}

fn post(w: &mut World, at: &str, config: &NetConfig) {
    w.input(
        at,
        Input::ProposeNetworkConfig {
            request: PROPOSAL,
            signature: config.sign(&SECRET),
            config: config.clone(),
            expect_head: None,
        },
    )
    .expect("node exists");
}

/// Every node runs `v1`, is Ready and unhalted, shows every member and shares one state.
fn assert_converged_on(w: &World, seed: u64, v1: &NetConfig, what: &str) {
    let all: Vec<ServerId> = current_members().iter().map(|(_, id)| *id).collect();
    let first = w.snapshot("a").expect("alive");
    for (n, _) in current_members() {
        let snap = w.snapshot(&n).expect("alive");
        assert!(
            snap.halted.is_none(),
            "seed {seed} {what}: {n} halted: {:?}",
            snap.halted
        );
        assert_eq!(
            snap.phase,
            Phase::Ready,
            "seed {seed} {what}: {n} not ready"
        );
        assert_eq!(
            snap.state.network.as_ref(),
            Some(v1),
            "seed {seed} {what}: {n} not on v1"
        );
        assert_eq!(
            snap.state_hash, first.state_hash,
            "seed {seed} {what}: {n} diverged"
        );
        assert_eq!(
            snap.visible, all,
            "seed {seed} {what}: {n} does not see everyone"
        );
        let node = w.node(&n).expect("alive");
        assert_eq!(
            node.network().to_net_config(1, v1.admin_key),
            *v1,
            "seed {seed} {what}: {n}'s effective network is not v1"
        );
    }
}

/// A network running v1 started without g; g starts later on the older file.
fn late_start(seed: u64) -> (World, NetConfig) {
    let v1 = signed_v1();
    let mut w = World::new(seed, specs(), current_links());
    w.kill("g");
    w.run_for_ms(BOOT_MS + 3_000);
    post(&mut w, "a", &v1);
    w.run_for_ms(5_000);
    assert!(
        w.outputs_for(PROPOSAL)
            .iter()
            .any(|o| matches!(o, Output::Created { .. })),
        "seed {seed}: v1 not accepted: {:?}",
        w.outputs_for(PROPOSAL)
    );
    w.restart("g", node_config("g", 6, old_network()));
    w.run_for_ms(20_000);
    (w, v1)
}

/// The old file with only the members the signed config dropped (it lists e).
fn old_network_extra_only() -> NetworkConfig {
    let mut net = old_network();
    let current = current_network();
    net.members
        .extend(current.members.iter().filter(|m| m.name == "e").cloned());
    net.links.extend(
        current
            .links
            .iter()
            .filter(|l| l.a == "e" || l.b == "e")
            .cloned(),
    );
    net
}

/// The current file without e, the member the signed config added.
fn old_network_missing_only() -> NetworkConfig {
    let mut net = current_network();
    net.members.retain(|m| m.name != "e");
    net.links.retain(|l| l.a != "e" && l.b != "e");
    net
}

#[test]
fn member_on_an_older_file_joins_and_adopts_the_signed_config() {
    for seed in seed_range_capped(20) {
        let (w, v1) = late_start(seed);
        assert_converged_on(&w, seed, &v1, "late start");
    }
}

/// g cannot link for longer than its join grace, so it is Ready on its own genesis on the file it was given; then
/// it links. With a file lacking e it used to close every link that carried e's beacons or events ("unknown
/// origin"), so the heal never completed: it stayed on a branch of its own, on the unsigned file, invisible.
#[test]
fn member_on_an_older_file_ready_by_grace_still_adopts_the_signed_config() {
    type File = fn() -> NetworkConfig;
    let files: [(&str, File); 3] = [
        ("old file", old_network),
        ("dropped members only", old_network_extra_only),
        ("added member missing", old_network_missing_only),
    ];
    for seed in seed_range_capped(20) {
        for (what, file) in files {
            let v1 = signed_v1();
            let mut w = World::new(seed, specs(), current_links());
            w.kill("g");
            w.run_for_ms(BOOT_MS + 3_000);
            post(&mut w, "a", &v1);
            w.run_for_ms(5_000);
            assert!(
                w.outputs_for(PROPOSAL)
                    .iter()
                    .any(|o| matches!(o, Output::Created { .. })),
                "seed {seed} {what}: v1 not accepted"
            );
            w.link_down("a", "g");
            w.link_down("b", "g");
            w.restart("g", node_config("g", 6, file()));
            w.run_for_ms(30_000);
            let g = w.snapshot("g").expect("alive");
            assert_eq!(
                g.phase,
                Phase::Ready,
                "seed {seed} {what}: g not Ready by grace"
            );
            assert_eq!(g.state.network, None, "seed {seed} {what}");
            w.link_up("a", "g");
            w.link_up("b", "g");
            w.run_for_ms(20_000);
            assert_converged_on(&w, seed, &v1, what);
        }
    }
}

/// A cold start of the whole network with g on the old file from the start, v1 posted once the hubs run.
#[test]
fn member_on_an_older_file_in_a_cold_start_adopts_the_signed_config() {
    for seed in seed_range_capped(20) {
        let v1 = signed_v1();
        let mut specs = specs();
        for s in &mut specs {
            if s.name == "g" {
                s.config = node_config("g", 6, old_network());
            }
        }
        let mut w = World::new(seed, specs, current_links());
        w.run_for_ms(BOOT_MS + 3_000);
        post(&mut w, "a", &v1);
        w.run_for_ms(20_000);
        assert_converged_on(&w, seed, &v1, "cold start");
    }
}

/// Once g holds v1, a split and heal, a hot reload and a restart, each on the same old file, leave it on v1.
#[test]
fn member_on_an_older_file_never_goes_back_to_it() {
    for seed in seed_range_capped(20) {
        let (mut w, v1) = late_start(seed);
        assert_converged_on(&w, seed, &v1, "late start");
        w.link_down("a", "g");
        w.link_down("b", "g");
        w.run_for_ms(10_000);
        assert_eq!(
            w.snapshot("g").expect("alive").state.network.as_ref(),
            Some(&v1),
            "seed {seed}: g dropped v1 while cut off"
        );
        w.link_up("a", "g");
        w.link_up("b", "g");
        w.run_for_ms(15_000);
        assert_converged_on(&w, seed, &v1, "heal");
        w.handover_with("g", node_config("g", 6, old_network()), false)
            .expect("handover");
        w.run_for_ms(10_000);
        assert_converged_on(&w, seed, &v1, "hot reload");
        w.restart("g", node_config("g", 6, old_network()));
        w.run_for_ms(20_000);
        assert_converged_on(&w, seed, &v1, "restart");
    }
}
