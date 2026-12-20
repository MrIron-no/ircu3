//! Heal damping over repeated cut-offs, as a test network's milestone runs produce them: hub1 and the service member
//! x (zero votes, linked to every hub, a protocol 4 build) cut off from hub2, hub3, leaf1 and leaf2 by a firewall
//! (black holes, no reset) for 10 s, every 3 minutes. From the second cut-off on, each heal waits out its hold
//! (`Split::heal_hold_ms`: 15 s, doubling up to `ping_freq`), and never much longer: every server shows every other
//! one again within the hold plus a few seconds. Runs are deterministic per seed.

use std::collections::BTreeMap;

use ircu3_core::ids::ServerId;
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::frame::{ProtocolRange, ProtocolVersion};
use ircu3_node::split::{HEAL_DAMP_BASE_MS, HEAL_DAMP_FORGET_MS};
use ircu3_sim::net::Impairment;
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, seed_range_capped};

const MS: u64 = 1_000_000;

const NODES: [(&str, u32, Role); 6] = [
    ("hub1", 1, Role::Hub),
    ("hub2", 2, Role::Hub),
    ("hub3", 3, Role::Hub),
    ("leaf1", 101, Role::Leaf),
    ("leaf2", 102, Role::Leaf),
    ("x", 1001, Role::Service),
];

const LINKS: [(&str, &str); 10] = [
    ("hub1", "hub2"),
    ("hub1", "hub3"),
    ("hub2", "hub3"),
    ("hub1", "leaf1"),
    ("hub2", "leaf1"),
    ("hub2", "leaf2"),
    ("hub3", "leaf2"),
    ("hub1", "x"),
    ("hub2", "x"),
    ("hub3", "x"),
];

/// The side cut off: hub1 and the service member.
fn cut_off(name: &str) -> bool {
    name == "hub1" || name == "x"
}

fn network() -> NetworkConfig {
    NetworkConfig {
        name: "simnet".into(),
        casemapping: "rfc1459".into(),
        members: NODES
            .iter()
            .map(|&(name, id, role)| Member {
                name: name.into(),
                id: ServerId(id),
                role,
                address: (role != Role::Service).then(|| format!("{name}:7000")),
                cert_sha256: vec!["0".repeat(64)],
                key_sha256: Vec::new(),
                votes: None,
                client_address: None,
            })
            .collect(),
        links: LINKS
            .iter()
            .map(|(a, b)| LinkSpec {
                a: a.to_string(),
                b: b.to_string(),
            })
            .collect(),
    }
}

fn world(seed: u64) -> World {
    let specs = NODES
        .iter()
        .map(|&(name, id, _)| SimNodeSpec {
            name: name.to_string(),
            config: NodeConfig::with_defaults(name, ServerId(id), network()),
        })
        .collect();
    let links = LINKS
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let old = ProtocolRange {
        min: ProtocolVersion::V4,
        max: ProtocolVersion::V4,
    };
    let mut w = World::with_options(
        seed,
        specs,
        links,
        WorldOptions {
            protocols: BTreeMap::from([("x".to_string(), old)]),
            ..WorldOptions::default()
        },
    );
    w.run_for_ms(BOOT_MS + 5_000);
    w
}

/// Every server shows every server.
fn all_visible(w: &World) -> bool {
    NODES.iter().all(|&(name, _, _)| {
        w.snapshot(name)
            .is_some_and(|s| s.visible.len() == NODES.len())
    })
}

/// A heal waits out its hold, and then joins the sides at once. Before, a side that had not partitioned yet when the
/// cut ended (the other side had) partitioned only on hearing the other side's offer, once both holds had run out;
/// that Partition restarted its own hold, the other side's offer ran out meanwhile, and the failed heal held both
/// sides back once more: 117 s instead of 96 s after a 90 s hold here, and up to twice the hold in general.
#[test]
fn repeated_cut_offs_heal_after_their_hold_and_no_later() {
    let ping_freq_ms = NodeConfig::with_defaults("hub1", ServerId(1), network()).ping_freq_ms;
    const CUT_MS: u64 = 10_000;
    const EVERY_MS: u64 = 180_000;
    const ROUNDS: u32 = 8;
    // Each cut-off within the forget window of the one before: the holds keep growing.
    const { assert!(EVERY_MS < HEAL_DAMP_FORGET_MS) };
    // Each seed simulates about 25 minutes of a six-server mesh: even an explicit SIM_SEEDS sweep runs at most 100.
    for seed in seed_range_capped(3).take(100) {
        let mut w = world(seed);
        assert!(all_visible(&w), "seed {seed}: not converged at the start");
        for round in 0..ROUNDS {
            let what = format!("seed {seed} round {round}");
            let start = w.now().mono_ns;
            let cut = Impairment {
                blackhole_until_ns: start + CUT_MS * MS,
                ..Impairment::default()
            };
            for (a, b) in LINKS {
                if cut_off(a) != cut_off(b) {
                    w.impair_link(a, b, cut);
                }
            }
            w.run_for_ms(CUT_MS);
            // The hold of the round-th cut-off within the forget window (none for the first).
            let hold_ms = match round {
                0 => 0,
                n => (HEAL_DAMP_BASE_MS << (n - 1).min(16)).min(ping_freq_ms),
            };
            let budget_ms = hold_ms + 10_000;
            let mut back = None;
            for step in 1..=budget_ms / 500 {
                w.run_for_ms(500);
                if all_visible(&w) {
                    back = Some(step * 500);
                    break;
                }
            }
            assert!(
                back.is_some(),
                "{what}: not every server shown again within {budget_ms} ms of the cut's end (hold {hold_ms} ms)"
            );
            let spent = (w.now().mono_ns - start) / MS;
            w.run_for_ms(EVERY_MS.saturating_sub(spent));
        }
    }
}
