//! A rolling hot upgrade to a newer mesh protocol in the simulator: every server starts on the build before this one
//! (protocol 1 only, played by a node limited to it), then each is hot upgraded (`ircd upgrade`, a handover) to this
//! build, which speaks protocols 1 and 2 and reports another version string. A link between an upgraded and a not yet
//! upgraded server stays at 1; a link moves to 2 in-band as soon as both its ends are upgraded, without being
//! dropped, and the mesh never notices.
//!
//! Protocol 2 carries each server's version in its topology: a server shows another's version once a path of
//! protocol 2 links joins them, and none for a server still on protocol 1.

use std::collections::BTreeMap;

use ircu3_core::ids::ServerId;
use ircu3_node::frame::{ProtocolRange, ProtocolVersion};
use ircu3_node::io::{LinkId, MeshServer, NodeSnapshot};
use ircu3_sim::{BOOT_MS, World, WorldOptions, for_each_seed, node_specs, seed_range_capped};

const NAMES: [&str; 4] = ["h1", "h2", "h3", "h4"];

/// The build before this one: protocol 1 only.
const OLD: ProtocolRange = ProtocolRange {
    min: ProtocolVersion::V1,
    max: ProtocolVersion::V1,
};

/// The upgraded build: this one (protocols 1 and 2).
const UPGRADED: ProtocolRange = ProtocolRange::BUILD;

/// The version strings of the two builds.
const OLD_VERSION: &str = "ircu3-v0.0.9";
const NEW_VERSION: &str = "ircu3-v0.1.0";

/// h1-h4 fully meshed, all on the build before this one.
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
    let options = WorldOptions {
        protocols: NAMES.iter().map(|n| (n.to_string(), OLD)).collect(),
        ..WorldOptions::default()
    };
    let mut w = World::with_options(seed, node_specs(&members, &links), links, options);
    for n in NAMES {
        w.set_version(n, OLD_VERSION).expect("a version");
    }
    w
}

/// A hot upgrade of `name` to this build.
fn upgrade(w: &mut World, name: &str) {
    w.handover_to(name, UPGRADED).expect("handover");
    w.set_version(name, NEW_VERSION).expect("a version");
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

/// The version `at` shows for `name`.
fn version(w: &World, at: &str, name: &str) -> Option<String> {
    heard(w, at, name).version.map(|v| v.to_string())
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

/// Every server shows its own version and, of the others, those of the `upgraded` ones when it is one of them (a
/// path of protocol 2 links joins them), none of the rest.
fn assert_versions(w: &World, seed: u64, upgraded: &[&str]) {
    for at in NAMES {
        for of in NAMES {
            let want = if at == of {
                Some(if upgraded.contains(&at) {
                    NEW_VERSION
                } else {
                    OLD_VERSION
                })
            } else if upgraded.contains(&at) && upgraded.contains(&of) {
                Some(NEW_VERSION)
            } else {
                None
            };
            assert_eq!(
                version(w, at, of).as_deref(),
                want,
                "seed {seed}: {of}'s version at {at}"
            );
        }
    }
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
        assert_versions(&w, seed, &[]);

        // h3 first: its peers cannot go higher, every link stays at protocol 1.
        upgrade(&mut w, "h3");
        w.run_for_ms(20_000);
        assert!(
            protocols(&w, seed).iter().all(|&(_, _, p)| p == Some(1)),
            "seed {seed}: {:?}",
            protocols(&w, seed)
        );
        assert_versions(&w, seed, &["h3"]);

        // h4 next: the h3-h4 link moves to 2, a mixed pair stays at 1.
        upgrade(&mut w, "h4");
        w.run_for_ms(5_000);
        for (a, b, p) in protocols(&w, seed) {
            let both = [a, b].iter().all(|n| ["h3", "h4"].contains(n));
            assert_eq!(p, Some(if both { 2 } else { 1 }), "seed {seed}: {a}-{b}");
        }
        assert_converged(&w, seed);
        assert_versions(&w, seed, &["h3", "h4"]);

        // Then the rest: every link at 2, none of them ever dropped.
        upgrade(&mut w, "h1");
        upgrade(&mut w, "h2");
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
        assert_versions(&w, seed, &NAMES);
    });
}

/// A server hot upgraded alone keeps protocol 1 on all its links, and a reconnect does not change that: the peers'
/// preambles still say 1. Nobody learns its new version.
#[test]
fn a_mixed_pair_stays_at_protocol_1() {
    for_each_seed(seed_range_capped(5), |seed| {
        let mut w = world(seed);
        w.run_for_ms(BOOT_MS + 5_000);
        upgrade(&mut w, "h1");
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
        assert_versions(&w, seed, &["h1"]);
    });
}

/// A mesh of this build where one server stays on the build before it: links among this build's servers speak 2 and
/// carry versions; the protocol 1 server's links stay at 1, and it shows only its own version, and nobody shows its.
#[test]
fn a_protocol_1_server_in_a_mesh_of_this_build_shows_none() {
    for_each_seed(seed_range_capped(5), |seed| {
        let mut w = world(seed);
        w.run_for_ms(BOOT_MS + 5_000);
        for n in ["h1", "h2", "h3"] {
            upgrade(&mut w, n);
        }
        w.run_for_ms(10_000);
        assert_converged(&w, seed);
        for (a, b, p) in protocols(&w, seed) {
            let old = a == "h4" || b == "h4";
            assert_eq!(p, Some(if old { 1 } else { 2 }), "seed {seed}: {a}-{b}");
        }
        assert_versions(&w, seed, &["h1", "h2", "h3"]);
    });
}
