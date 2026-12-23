//! Mixed mesh protocols in the simulator: rolling hot upgrades (`ircd upgrade`, a handover) from the build of protocol
//! 2 to this one, and meshes where both run side by side. The build of protocol 2 only is played by nodes limited to
//! that range; this build speaks 2 and 3. A link between two builds speaks the highest protocol both speak; a link
//! moves up in-band as soon as both its ends are upgraded, without being dropped, and the mesh never notices.
//! Protocol 1 is retired: a server that speaks it only is refused by this build's servers.
//!
//! Both protocols carry each server's version in its topology, so every server shows every other's. Protocol 3
//! carries the message stream positions (frame kind 14): a server that restarts gets each other server's next client
//! message at once when all its links speak 3, and after the message gap timeout otherwise.

use std::collections::BTreeMap;

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_node::config::DEFAULT_MSG_GAP_TIMEOUT_MS;
use ircu3_node::frame::{ProtocolRange, ProtocolVersion};
use ircu3_node::io::{Input, LinkId, MeshServer, MsgKind, MsgTarget, NodeSnapshot};
use ircu3_sim::{BOOT_MS, World, WorldOptions, for_each_seed, node_specs, seed_range_capped};

const NAMES: [&str; 4] = ["h1", "h2", "h3", "h4"];

/// A build: the mesh protocols it speaks and the version string it reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Build {
    protocols: ProtocolRange,
    version: &'static str,
}

/// A retired build of protocol 1 only.
const V1: Build = Build {
    protocols: ProtocolRange {
        min: ProtocolVersion(1),
        max: ProtocolVersion(1),
    },
    version: "ircu3-v0.0.9",
};

/// The build of protocol 2 only.
const V2: Build = Build {
    protocols: ProtocolRange {
        min: ProtocolVersion::V2,
        max: ProtocolVersion::V2,
    },
    version: "ircu3-v0.1.0",
};

/// This build: protocols 2 and 3.
const V3: Build = Build {
    protocols: ProtocolRange::BUILD,
    version: "ircu3-v0.2.0",
};

/// h1-h4 fully meshed, each on its build in `builds` (in `NAMES` order).
fn world(seed: u64, builds: [Build; 4]) -> World {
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
        protocols: NAMES
            .iter()
            .zip(builds)
            .map(|(n, b)| (n.to_string(), b.protocols))
            .collect(),
        ..WorldOptions::default()
    };
    let mut w = World::with_options(seed, node_specs(&members, &links), links, options);
    for (n, b) in NAMES.iter().zip(builds) {
        w.set_version(n, b.version).expect("a version");
    }
    w
}

/// A hot upgrade of `name` to `build`.
fn upgrade(w: &mut World, builds: &mut [Build; 4], name: &str, build: Build) {
    w.handover_to(name, build.protocols).expect("handover");
    w.set_version(name, build.version).expect("a version");
    builds[index(name)] = build;
}

fn index(name: &str) -> usize {
    NAMES.iter().position(|n| *n == name).expect("name")
}

fn id(name: &str) -> ServerId {
    ServerId(index(name) as u32 + 1)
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

/// Every link speaks the highest protocol both its ends' `builds` speak.
fn assert_protocols(w: &World, seed: u64, builds: &[Build; 4]) {
    for (a, b, p) in protocols(w, seed) {
        let want = builds[index(a)]
            .protocols
            .max
            .min(builds[index(b)].protocols.max);
        assert_eq!(p, Some(want.0), "seed {seed}: {a}-{b}");
    }
}

/// Every server shows every server's version, its own included.
fn assert_versions(w: &World, seed: u64, builds: &[Build; 4]) {
    for at in NAMES {
        for of in NAMES {
            assert_eq!(
                version(w, at, of).as_deref(),
                Some(builds[index(of)].version),
                "seed {seed}: {of}'s version at {at}"
            );
        }
    }
}

/// A rolling hot upgrade of every server from `from` to `to`: h3 first (its peers cannot go higher, every link stays
/// where it was), then h4 (the h3-h4 link moves up), then the rest. No link ever drops.
fn rolling_upgrade(seed: u64, from: Build, to: Build) {
    let mut builds = [from; 4];
    let mut w = world(seed, builds);
    w.run_for_ms(BOOT_MS + 5_000);
    assert_converged(&w, seed);
    let before = links(&w);
    assert_protocols(&w, seed, &builds);
    assert_versions(&w, seed, &builds);

    upgrade(&mut w, &mut builds, "h3", to);
    w.run_for_ms(20_000);
    assert_protocols(&w, seed, &builds);
    assert_versions(&w, seed, &builds);

    upgrade(&mut w, &mut builds, "h4", to);
    w.run_for_ms(5_000);
    assert_eq!(protocol(&w, "h3", "h4"), Some(to.protocols.max.0));
    assert_protocols(&w, seed, &builds);
    assert_converged(&w, seed);
    assert_versions(&w, seed, &builds);

    upgrade(&mut w, &mut builds, "h1", to);
    upgrade(&mut w, &mut builds, "h2", to);
    w.run_for_ms(5_000);
    assert!(
        protocols(&w, seed)
            .iter()
            .all(|&(_, _, p)| p == Some(to.protocols.max.0)),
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
    assert_versions(&w, seed, &builds);
}

#[test]
fn a_rolling_hot_upgrade_from_protocol_2_to_3_moves_each_link_up_without_a_drop() {
    for_each_seed(seed_range_capped(5), |seed| rolling_upgrade(seed, V2, V3));
}

/// A server hot upgraded alone keeps protocol 2 on all its links, and a reconnect does not change that: the peers'
/// preambles still say 2. Every server learns its new version.
#[test]
fn a_mixed_pair_stays_at_protocol_2() {
    for_each_seed(seed_range_capped(5), |seed| {
        let mut builds = [V2; 4];
        let mut w = world(seed, builds);
        w.run_for_ms(BOOT_MS + 5_000);
        upgrade(&mut w, &mut builds, "h1", V3);
        w.run_for_ms(20_000);
        w.link_down("h1", "h2");
        w.link_up("h1", "h2");
        w.run_for_ms(5_000);
        assert_converged(&w, seed);
        assert!(
            protocols(&w, seed).iter().all(|&(_, _, p)| p == Some(2)),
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
        assert_versions(&w, seed, &builds);
    });
}

/// Both builds side by side from the start: each pair links at the highest protocol both speak (h1 and h2 with
/// anyone at 2, h3-h4 at 3), the mesh converges, every server shows every version, and a restart keeps all of that.
#[test]
fn a_mesh_of_two_builds_links_each_pair_at_its_highest_common_protocol() {
    for_each_seed(seed_range_capped(5), |seed| {
        let builds = [V2, V2, V3, V3];
        let mut w = world(seed, builds);
        w.run_for_ms(BOOT_MS + 5_000);
        assert_converged(&w, seed);
        assert_protocols(&w, seed, &builds);
        assert_eq!(protocol(&w, "h3", "h4"), Some(3));
        assert_eq!(protocol(&w, "h2", "h3"), Some(2));
        assert_eq!(protocol(&w, "h1", "h2"), Some(2));
        assert_versions(&w, seed, &builds);
        let cfg = w.node("h3").expect("alive").config().clone();
        w.restart("h3", cfg);
        w.set_version("h3", V3.version).expect("a version");
        w.run_for_ms(15_000);
        assert_converged(&w, seed);
        assert_protocols(&w, seed, &builds);
        assert_versions(&w, seed, &builds);
        for n in NAMES {
            assert_eq!(
                snap(&w, n).counters.protocol_mismatches,
                0,
                "seed {seed}: {n}"
            );
        }
    });
}

/// A server of the retired protocol 1 only is refused on every link (no common protocol): it links with nobody, the
/// others converge without it. Upgraded to this build, it links at 3 and the mesh converges.
#[test]
fn a_protocol_1_server_is_refused() {
    for_each_seed(seed_range_capped(5), |seed| {
        let mut builds = [V1, V3, V3, V3];
        let mut w = world(seed, builds);
        w.run_for_ms(BOOT_MS + 5_000);
        assert!(
            snap(&w, "h1").links.iter().all(|l| !l.established),
            "seed {seed}: {:?}",
            snap(&w, "h1").links
        );
        let mismatches: u64 = NAMES
            .iter()
            .map(|n| snap(&w, n).counters.protocol_mismatches)
            .sum();
        assert!(mismatches > 0, "seed {seed}");
        let hashes: Vec<String> = ["h2", "h3", "h4"]
            .iter()
            .map(|n| snap(&w, n).state_hash)
            .collect();
        assert!(
            hashes.iter().all(|h| *h == hashes[0]),
            "seed {seed}: {hashes:?}"
        );
        for n in ["h2", "h3", "h4"] {
            assert_eq!(snap(&w, n).reachable.len(), 3, "seed {seed}: {n}");
            assert!(
                !snap(&w, n).reachable.contains(&id("h1")),
                "seed {seed}: {n}"
            );
        }
        upgrade(&mut w, &mut builds, "h1", V3);
        w.run_for_ms(20_000);
        assert_converged(&w, seed);
        assert_protocols(&w, seed, &builds);
        assert_versions(&w, seed, &builds);
    });
}

/// `from` sends a channel message straight to its node (as its IRC layer does for a user's `PRIVMSG`).
fn send(w: &mut World, from: &str, text: &str) {
    w.input(
        from,
        Input::SendMessage {
            from: SessionId(u128::from(id(from).0)),
            target: MsgTarget::Channel("#c".into()),
            kind: MsgKind::Privmsg,
            text: text.into(),
            tags: BTreeMap::new(),
        },
    )
    .expect("alive");
}

/// Whether `at` delivered `text` from `from`.
fn got(w: &World, at: &str, from: &str, text: &str) -> bool {
    w.delivered(at)
        .iter()
        .any(|m| m.origin.server == id(from) && m.text == text)
}

/// h2 has sent messages for a while; h1 restarts. Once the mesh shows it again, h2's next message reaches h1 at once
/// (`at_once`) or only after the gap timeout; every other server gets it at once.
fn next_message_after_a_restart(seed: u64, builds: [Build; 4], at_once: bool) {
    let mut w = world(seed, builds);
    w.run_for_ms(BOOT_MS + 5_000);
    for i in 0..3 {
        send(&mut w, "h2", &format!("before {i}"));
        w.run_for_ms(100);
    }
    let cfg = w.node("h1").expect("alive").config().clone();
    w.restart("h1", cfg);
    let mut waited = 0;
    while !NAMES
        .iter()
        .all(|n| snap(&w, n).visible.len() == NAMES.len())
    {
        assert!(waited < 30_000, "seed {seed}: h1 never visible again");
        w.run_for_ms(100);
        waited += 100;
    }
    w.run_for_ms(1_000);
    send(&mut w, "h2", "after");
    w.run_for_ms(300);
    for n in ["h3", "h4"] {
        assert!(got(&w, n, "h2", "after"), "seed {seed}: at {n}");
    }
    assert_eq!(got(&w, "h1", "h2", "after"), at_once, "seed {seed}");
    w.run_for_ms(DEFAULT_MSG_GAP_TIMEOUT_MS + 1_000);
    assert!(got(&w, "h1", "h2", "after"), "seed {seed}: late");
}

/// Over protocol 3 the restarted server's peers tell it where h2's stream stands: the next message is delivered at
/// once.
#[test]
fn a_restarted_server_gets_the_next_message_at_once_over_protocol_3() {
    for_each_seed(seed_range_capped(5), |seed| {
        next_message_after_a_restart(seed, [V3; 4], true);
    });
}

/// Over protocol 2 it waits the gap timeout for the messages it may have overtaken, and so it does if any of its
/// links speaks 2: that peer told it nothing.
#[test]
fn a_restarted_server_waits_the_gap_with_a_link_below_protocol_3() {
    for_each_seed(seed_range_capped(5), |seed| {
        next_message_after_a_restart(seed, [V2; 4], false);
        next_message_after_a_restart(seed, [V3, V3, V3, V2], false);
    });
}
