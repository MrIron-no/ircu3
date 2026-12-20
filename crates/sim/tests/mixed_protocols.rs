//! A rolling hot upgrade to a newer mesh protocol in the simulator. The newer build is played by the test-only
//! protocol after the current one (`ProtocolVersion::TEST_NEXT`): every server starts on this build (protocol 1), then
//! each is hot upgraded (`ircd upgrade`, a handover) to a build that speaks protocols 1 and 2. A link between an
//! upgraded and a not yet upgraded server stays at 1; a link moves to 2 in-band as soon as both its ends are upgraded,
//! without being dropped, and the mesh never notices.

use std::collections::BTreeMap;

use ircu3_core::ids::ServerId;
use ircu3_node::frame::{ProtocolRange, ProtocolVersion};
use ircu3_node::io::{LinkId, MeshServer, NodeSnapshot};
use ircu3_sim::{BOOT_MS, World, for_each_seed, node_specs, seed_range_capped};

const NAMES: [&str; 4] = ["h1", "h2", "h3", "h4"];

/// The upgraded build: this one's protocol and the next.
const UPGRADED: ProtocolRange = ProtocolRange {
    min: ProtocolVersion::V1,
    max: ProtocolVersion::TEST_NEXT,
};

/// h1-h4 fully meshed, all on this build.
fn world(seed: u64) -> World {
    let members: Vec<(String, ServerId)> = NAMES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let mut links = Vec::new();
    for (i, a) in NAMES.iter().enumerate() {
        for b in &NAMES[i + 1..] {
            links.push((a.to_string(), b.to_string()));
        }
    }
    World::new(seed, node_specs(&members, &links), links)
}

fn id(name: &str) -> ServerId {
    ServerId(NAMES.iter().position(|n| *n == name).expect("name") as u32 + 1)
}

fn snap(w: &World, name: &str) -> NodeSnapshot {
    w.snapshot(name).expect("alive")
}

/// How `at` hears `name` in its mesh view.
fn heard(w: &World, at: &str, name: &str) -> MeshServer {
    snap(w, at)
        .mesh
        .into_iter()
        .find(|m| m.server == id(name))
        .expect("in the mesh view")
}

/// The protocol of `at`'s established link to `peer`.
fn protocol(w: &World, at: &str, peer: &str) -> Option<u16> {
    snap(w, at)
        .links
        .iter()
        .find(|l| l.peer == id(peer) && l.established)
        .and_then(|l| l.protocol)
}

/// Every server's links: per (server, peer), the link id and when it was established. A link that dropped and came
/// back has another id and a later time.
fn links(w: &World) -> BTreeMap<(String, ServerId), (LinkId, Option<u64>)> {
    let mut all = BTreeMap::new();
    for n in NAMES {
        for l in snap(w, n).links {
            assert!(l.established, "{n}: {l:?}");
            all.insert((n.to_string(), l.peer), (l.link, l.established_ms));
        }
    }
    all
}

fn assert_converged(w: &World, seed: u64) {
    let hashes: Vec<String> = NAMES.iter().map(|n| snap(w, n).state_hash).collect();
    assert!(
        hashes.iter().all(|h| *h == hashes[0]),
        "seed {seed}: {hashes:?}"
    );
    for n in NAMES {
        assert_eq!(snap(w, n).reachable.len(), 4, "seed {seed}: {n}");
    }
}

/// The protocol of every link, as `(a, b, protocol)` with `a` before `b`, each seen from both ends alike.
fn protocols(w: &World, seed: u64) -> Vec<(&'static str, &'static str, Option<u16>)> {
    let mut all = Vec::new();
    for (i, a) in NAMES.iter().enumerate() {
        for b in &NAMES[i + 1..] {
            let p = protocol(w, a, b);
            assert_eq!(
                p,
                protocol(w, b, a),
                "seed {seed}: {a}-{b} seen from both ends"
            );
            all.push((*a, *b, p));
        }
    }
    all
}

#[test]
fn a_rolling_hot_upgrade_moves_each_link_to_the_next_protocol_without_a_drop() {
    for_each_seed(seed_range_capped(5), |seed| {
        let mut w = world(seed);
        w.run_for_ms(BOOT_MS + 5_000);
        assert_converged(&w, seed);
        let before = links(&w);
        assert!(
            protocols(&w, seed).iter().all(|&(_, _, p)| p == Some(1)),
            "seed {seed}"
        );

        // h3 first: its peers cannot go higher, every link stays at protocol 1.
        w.handover_to("h3", UPGRADED).expect("handover");
        w.run_for_ms(20_000);
        assert!(
            protocols(&w, seed).iter().all(|&(_, _, p)| p == Some(1)),
            "seed {seed}: {:?}",
            protocols(&w, seed)
        );

        // h4 next: the h3-h4 link moves to 2, a mixed pair stays at 1.
        w.handover_to("h4", UPGRADED).expect("handover");
        w.run_for_ms(5_000);
        for (a, b, p) in protocols(&w, seed) {
            let both = [a, b].iter().all(|n| ["h3", "h4"].contains(n));
            assert_eq!(p, Some(if both { 2 } else { 1 }), "seed {seed}: {a}-{b}");
        }
        assert_converged(&w, seed);

        // Then the rest: every link at 2, none of them ever dropped.
        w.handover_to("h1", UPGRADED).expect("handover");
        w.handover_to("h2", UPGRADED).expect("handover");
        w.run_for_ms(5_000);
        assert!(
            protocols(&w, seed).iter().all(|&(_, _, p)| p == Some(2)),
            "seed {seed}: {:?}",
            protocols(&w, seed)
        );
        assert_converged(&w, seed);
        assert_eq!(links(&w), before, "seed {seed}: no link dropped");
        for n in NAMES {
            let c = snap(&w, n).counters;
            assert_eq!(c.protocol_switches, 3, "seed {seed}: {n}, one per link");
            assert_eq!(c.protocol_mismatches, 0, "seed {seed}: {n}");
        }
        for name in ["h2", "h3", "h4"] {
            let reports = heard(&w, "h1", name).link_reports.expect("link reports");
            assert_eq!(reports.len(), 3, "seed {seed}: {name}");
        }
    });
}

/// A server hot upgraded alone keeps protocol 1 on all its links, and a reconnect does not change that: the peers'
/// preambles still say 1.
#[test]
fn a_mixed_pair_stays_at_protocol_1() {
    for_each_seed(seed_range_capped(5), |seed| {
        let mut w = world(seed);
        w.run_for_ms(BOOT_MS + 5_000);
        w.handover_to("h1", UPGRADED).expect("handover");
        w.run_for_ms(20_000);
        w.link_down("h1", "h2");
        w.link_up("h1", "h2");
        w.run_for_ms(5_000);
        assert_converged(&w, seed);
        assert!(
            protocols(&w, seed).iter().all(|&(_, _, p)| p == Some(1)),
            "seed {seed}: {:?}",
            protocols(&w, seed)
        );
        for n in NAMES {
            assert_eq!(
                snap(&w, n).counters.protocol_switches,
                0,
                "seed {seed}: {n}"
            );
        }
    });
}
