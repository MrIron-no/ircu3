//! A growth checkpoint and a Hydra promotion after it: the `just irc-up` quick topology (hubs 1-3 with one vote each;
//! leaf1 on hub1+hub2, leaf2 on hub2+hub3, an external member on hub1+hub2, the tap on hub1), started on the released rules
//! with an external member joining late and the tap stopped (the hubs partition it away), every node hot reloaded
//! (`World::handover_with`) to advertise the next rules version, the tap started again so the network activates it.
//! Frequent checkpoints prune the history, so the tap joins by snapshot from outside the branch side and the leader's
//! growth checkpoint takes it back in. Then a Hydra session (primary leaf1, acked standby leaf2) and leaf1's server is
//! killed.
//!
//! The hubs' `Partition` without leaf1 must apply: the growth checkpoint grows `state.side` with the Log's branch side
//! (else the new side would be no subset of the state's and apply would ignore it, leaving alice owned by the dead
//! leaf1). It promotes the standby within the takeover budget, and leaf1's later restart changes nothing.

use ircu3_core::event::Payload;
use ircu3_core::ids::{Generation, ServerId, SessionId};
use ircu3_core::netconfig;
use ircu3_core::rules;
use ircu3_node::config::{NodeConfig, Role};
use ircu3_node::io::{InjectOp, Input, Output, RequestId};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, for_each_seed, network_config, seed_range_capped};

const SECRET: [u8; 32] = [7; 32];
const ALICE: SessionId = SessionId(0xa11ce);
const IP: &str = "192.0.2.7";
const NODES: [(&str, u32); 7] = [
    ("hub1", 1),
    ("hub2", 2),
    ("hub3", 3),
    ("leaf1", 101),
    ("leaf2", 102),
    ("masterbofh", 201),
    ("tap", 1000),
];
/// Short enough that the tap's history is pruned while it is down (it joins by snapshot).
const CHECKPOINT_MS: u64 = 3_000;

fn links() -> Vec<(String, String)> {
    [
        ("hub1", "hub2"),
        ("hub1", "hub3"),
        ("hub2", "hub3"),
        ("hub1", "leaf1"),
        ("hub2", "leaf1"),
        ("hub2", "leaf2"),
        ("hub3", "leaf2"),
        ("hub1", "tap"),
        ("hub1", "masterbofh"),
        ("hub2", "masterbofh"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect()
}

fn config(name: &str, max_rules: u16) -> NodeConfig {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .map(|(n, i)| (n.to_string(), ServerId(*i)))
        .collect();
    let mut network = network_config(&members, &links());
    for m in &mut network.members {
        if !m.name.starts_with("hub") {
            m.role = Role::Leaf;
        }
    }
    let id = NODES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, id)| ServerId(*id))
        .expect("a member");
    let mut c = NodeConfig::with_defaults(name, id, network);
    c.max_rules_version = max_rules;
    c.allow_unreleased_rules = max_rules > rules::SUPPORTED_MAX_RULES;
    c.admin_key = Some(netconfig::public_key(&SECRET));
    c.checkpoint_interval_ms = CHECKPOINT_MS;
    c
}

/// Injects `op` at `node`, runs 500 ms, and returns the created event (panics on a refusal).
fn op(w: &mut World, seed: u64, node: &str, op: InjectOp) -> ircu3_core::event::Event {
    let req = w.inject(node, op.clone()).expect("node exists");
    w.run_for_ms(500);
    w.outputs_for(req)
        .iter()
        .find_map(|o| match o {
            Output::Created { event, .. } => Some(event.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("seed {seed}: {op:?} at {node}: {:?}", w.outputs_for(req)))
}

fn owner(w: &World, node: &str) -> Option<(ServerId, Generation)> {
    w.node(node)?
        .state()
        .users
        .get(&ALICE)
        .map(|u| (u.owner.server, u.generation))
}

/// The network up to the Hydra session, as the incident's history built it.
fn incident_world(seed: u64) -> World {
    let specs = NODES
        .iter()
        .map(|(n, _)| SimNodeSpec {
            name: n.to_string(),
            config: config(n, rules::SUPPORTED_MAX_RULES),
        })
        .collect();
    let mut w = World::new(seed, specs, links());
    // an external member joins later.
    w.kill("masterbofh");
    w.run_for_ms(BOOT_MS + 14_000);
    w.restart(
        "masterbofh",
        config("masterbofh", rules::SUPPORTED_MAX_RULES),
    );
    w.run_for_ms(20_000);
    let net = config("hub1", rules::SUPPORTED_MAX_RULES)
        .network
        .to_net_config(1, netconfig::public_key(&SECRET));
    w.input(
        "hub1",
        Input::ProposeNetworkConfig {
            request: RequestId(1 << 40),
            signature: net.sign(&SECRET),
            config: net,
            expect_head: None,
        },
    )
    .expect("hub1 exists");
    w.run_for_ms(5_000);
    // The tap is stopped and partitioned away; every other node is hot reloaded with the next rules allowed.
    w.kill("tap");
    w.run_for_ms(20_000);
    for (n, _) in NODES {
        if w.is_alive(n) {
            w.handover_with(n, config(n, rules::UNRELEASED_MAX_RULES), false)
                .expect("handover");
        }
    }
    w.run_for_ms(5_000);
    w.restart("tap", config("tap", rules::UNRELEASED_MAX_RULES));
    w.run_for_ms(30_000);
    for (n, _) in NODES {
        let s = w.snapshot(n).expect("alive");
        assert_eq!(
            s.rules_version,
            rules::UNRELEASED_MAX_RULES,
            "seed {seed}: {n}"
        );
        assert_eq!(
            s.state.side.as_ref().map(|s| s.len()),
            Some(NODES.len()),
            "seed {seed}: {n}: the tap was taken back into the applied side"
        );
        assert!(
            s.state.absent_since.is_empty(),
            "seed {seed}: {n}: {:?}",
            s.state.absent_since
        );
    }
    assert_eq!(
        w.snapshot("tap").expect("alive").counters.snapshot_joins,
        1,
        "seed {seed}: the tap must join by snapshot (the growth checkpoint path)"
    );
    w
}

/// alice on leaf1 with an acked standby on leaf2.
fn session(w: &mut World, seed: u64) {
    op(
        w,
        seed,
        "leaf1",
        InjectOp::Register {
            session: ALICE,
            nick: "alice".into(),
            ident: "a".into(),
            host: "a.example".into(),
            realname: "Alice".into(),
            account: Some("acct".into()),
            invisible: false,
        },
    );
    op(
        w,
        seed,
        "leaf1",
        InjectOp::HydraEnable {
            session: ALICE,
            token_hash: [1; 32],
            ip: IP.into(),
        },
    );
    let e = op(
        w,
        seed,
        "leaf2",
        InjectOp::HydraAttach {
            session: ALICE,
            account: "acct".into(),
            ip: IP.into(),
        },
    );
    let Payload::HydraAttach { attach, .. } = e.payload else {
        panic!("seed {seed}: {e:?}");
    };
    op(
        w,
        seed,
        "leaf1",
        InjectOp::HydraAck {
            session: ALICE,
            attach,
        },
    );
    w.run_for_ms(1_000);
}

#[test]
fn a_leaf_kill_after_a_growth_checkpoint_promotes_the_standby() {
    // A world of over a minute and a half per seed: seeds run in parallel.
    for_each_seed(seed_range_capped(4), |seed| {
        let mut w = incident_world(seed);
        session(&mut w, seed);
        assert_eq!(
            owner(&w, "hub1"),
            Some((ServerId(101), Generation(0))),
            "seed {seed}"
        );
        w.kill("leaf1");
        let cfg = config("hub1", rules::UNRELEASED_MAX_RULES);
        let budget = cfg.reachability_timeout_ms + cfg.partition_settle_ms + 1_500;
        w.run_for_ms(budget);
        for (n, _) in NODES.iter().filter(|(n, _)| *n != "leaf1") {
            let s = w.node(n).expect("alive").state();
            assert_eq!(
                owner(&w, n),
                Some((ServerId(102), Generation(1))),
                "seed {seed}: {n}: no promotion within {budget} ms (side {:?})",
                s.side
            );
            assert!(
                s.absent_since.contains_key(&ServerId(101)),
                "seed {seed}: {n}"
            );
        }
        // leaf1 comes back as a new incarnation: nothing changes for alice.
        w.restart("leaf1", config("leaf1", rules::UNRELEASED_MAX_RULES));
        w.run_for_ms(15_000);
        let hash = w.snapshot("hub1").expect("alive").state_hash;
        for (n, _) in NODES {
            let s = w.snapshot(n).expect("alive");
            assert_eq!(s.state_hash, hash, "seed {seed}: {n} diverged");
            assert_eq!(
                owner(&w, n),
                Some((ServerId(102), Generation(1))),
                "seed {seed}: {n}"
            );
        }
    });
}
