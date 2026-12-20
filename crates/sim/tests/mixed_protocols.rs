//! A rolling upgrade to mesh protocol 5 in the simulator: servers of a protocol 4 build and of this one share one
//! mesh, links between them speak protocol 4 and carry no link reports, and the link reports of the protocol 5
//! servers reach every protocol 5 server. Hot upgrading the old servers keeps their links at protocol 4 until they
//! reconnect; from then on they report their links too.

use std::collections::BTreeMap;

use ircu3_core::ids::ServerId;
use ircu3_node::frame::{ProtocolRange, ProtocolVersion};
use ircu3_node::io::{HoldCause, Input, MeshServer, NodeSnapshot, RequestId};
use ircu3_sim::{BOOT_MS, World, WorldOptions, node_specs};

const NAMES: [&str; 4] = ["h1", "h2", "h3", "h4"];

const OLD: ProtocolRange = ProtocolRange {
    min: ProtocolVersion::V4,
    max: ProtocolVersion::V4,
};

/// h1-h4 fully meshed, h3 and h4 running a protocol 4 build.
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
    World::with_options(
        seed,
        node_specs(&members, &links),
        links,
        WorldOptions {
            protocols: BTreeMap::from([("h3".to_string(), OLD), ("h4".to_string(), OLD)]),
            ..WorldOptions::default()
        },
    )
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

fn assert_converged(w: &World) {
    let hashes: Vec<String> = NAMES.iter().map(|n| snap(w, n).state_hash).collect();
    assert!(hashes.iter().all(|h| *h == hashes[0]), "{hashes:?}");
    for n in NAMES {
        assert_eq!(snap(w, n).reachable.len(), 4, "{n}");
    }
}

#[test]
fn a_rolling_upgrade_mixes_protocol_4_and_5_and_ends_with_link_reports_everywhere() {
    for seed in 0..5 {
        let mut w = world(seed);
        w.run_for_ms(BOOT_MS + 5_000);
        assert_converged(&w);
        assert_eq!(protocol(&w, "h1", "h2"), Some(5), "seed {seed}");
        assert_eq!(protocol(&w, "h1", "h3"), Some(4), "seed {seed}");
        assert_eq!(protocol(&w, "h3", "h4"), Some(4), "seed {seed}");
        assert!(heard(&w, "h1", "h2").link_reports.is_some(), "seed {seed}");
        for old in ["h3", "h4"] {
            let m = heard(&w, "h1", old);
            assert!(m.links.is_some_and(|l| l.len() == 3), "seed {seed}: {old}");
            assert_eq!(m.link_reports, None, "seed {seed}: {old}");
        }

        // h2's SQUIT of h3 reaches h1 in h2's link reports; the old h3 says nothing about it.
        w.input(
            "h2",
            Input::LinkDrop {
                request: RequestId(1),
                peer: id("h3"),
                hold_ms: 60_000,
            },
        )
        .expect("alive");
        w.run_for_ms(3_000);
        let hold = heard(&w, "h1", "h2")
            .link_reports
            .and_then(|r| r.into_iter().find(|r| r.peer == id("h3")))
            .and_then(|r| r.hold)
            .map(|h| h.cause);
        assert_eq!(hold, Some(HoldCause::Operator), "seed {seed}");
        assert_eq!(heard(&w, "h1", "h3").link_reports, None, "seed {seed}");
        w.input(
            "h2",
            Input::LinkDial {
                request: RequestId(2),
                peer: id("h3"),
            },
        )
        .expect("alive");
        w.link_down("h2", "h3");
        w.link_up("h2", "h3");
        w.run_for_ms(3_000);
        assert_converged(&w);

        // Hot upgrade of h3 and h4: their links keep protocol 4 until they reconnect.
        for old in ["h3", "h4"] {
            w.handover(old).expect("handover");
        }
        w.run_for_ms(2_000);
        assert_eq!(protocol(&w, "h1", "h3"), Some(4), "seed {seed}");
        assert_eq!(heard(&w, "h1", "h3").link_reports, None, "seed {seed}");
        for (a, b) in [
            ("h1", "h3"),
            ("h2", "h3"),
            ("h1", "h4"),
            ("h2", "h4"),
            ("h3", "h4"),
        ] {
            w.link_down(a, b);
            w.link_up(a, b);
        }
        w.run_for_ms(5_000);
        assert_converged(&w);
        for a in NAMES {
            for b in NAMES.iter().filter(|b| **b != a) {
                assert_eq!(protocol(&w, a, b), Some(5), "seed {seed}: {a}-{b}");
            }
        }
        for name in ["h2", "h3", "h4"] {
            let reports = heard(&w, "h1", name).link_reports.expect("link reports");
            assert_eq!(reports.len(), 3, "seed {seed}: {name}");
            assert!(
                reports
                    .iter()
                    .all(|r| r.since_ms > 0 && r.hold.is_none() && r.dial.is_none()),
                "seed {seed}: {name}: {reports:?}"
            );
        }
    }
}
