//! Server versions (`frame::Topology::version`): each server's version string reaches every other server through
//! the beacon digests' topologies, over links of every protocol this build speaks. A server that reports none shows
//! none.

use super::*;
use crate::frame::ProtocolVersion;
use crate::summary::summarize;

/// The build before this one: protocol 2 only.
const OLD: ProtocolRange = ProtocolRange {
    min: ProtocolVersion::V2,
    max: ProtocolVersion::V2,
};

fn version(s: &str) -> Option<ServerVersion> {
    Some(ServerVersion::new(s).expect("a valid version"))
}

/// `n` members named hubN, each reporting `v<N>`, the nodes in `old` speaking protocol 2 only, linked along `edges`,
/// then ticked to 3 s.
fn mesh(n: u32, old: &[usize], edges: &[(usize, usize)]) -> Mesh {
    let mut m = Mesh::new(n, &[]);
    for (i, node) in m.nodes.iter_mut().enumerate() {
        node.set_version(version(&format!("v{}", i + 1)));
        if old.contains(&i) {
            node.set_protocols(OLD);
        }
    }
    for &(a, b) in edges {
        m.connect(a, b);
    }
    m.run();
    tick_to(&mut m, 500, 3_000);
    m
}

/// Ticks every node every 500 ms from `from` to `to`.
fn tick_to(m: &mut Mesh, from: u64, to: u64) {
    let mut ms = from;
    while ms <= to {
        m.tick_all(ms);
        ms += 500;
    }
}

/// The versions node `at` shows for hub1..hubN in its summary; `Node::server_version` agrees.
fn versions(m: &Mesh, at: usize) -> Vec<Option<String>> {
    let shown: Vec<Option<String>> = summarize(&m.nodes[at].snapshot())
        .mesh
        .into_iter()
        .map(|s| s.version)
        .collect();
    for (i, v) in shown.iter().enumerate() {
        let id = ServerId(i as u32 + 1);
        let known = m.nodes[at].server_version(id).map(|v| v.to_string());
        assert_eq!(&known, v, "hub{} on hub{}", i + 1, at + 1);
    }
    shown
}

fn all_known(n: usize) -> Vec<Option<String>> {
    (1..=n).map(|i| Some(format!("v{i}"))).collect()
}

/// A hot upgrade of node `i` to this build: the node goes through a handover's encoding (which keeps no version),
/// then runs on this build's protocols and reports `v`.
fn hot_upgrade(m: &mut Mesh, i: usize, v: &str) {
    let blob = ircu3_core::encoding::encode(&m.nodes[i]);
    m.nodes[i] = ircu3_core::encoding::decode(&blob).expect("the handover decodes");
    assert_eq!(m.nodes[i].version(), None, "the new build sets its own");
    assert_eq!(m.nodes[i].protocols(), ProtocolRange::BUILD);
    m.nodes[i].set_version(version(v));
}

/// Every server shows every server's version, relayed ones included (hub1 hears hub3 through hub2 only).
#[test]
fn every_server_learns_every_version() {
    let m = mesh(3, &[], &[(0, 1), (1, 2)]);
    for at in 0..3 {
        assert_eq!(versions(&m, at), all_known(3), "at hub{}", at + 1);
    }
}

/// A server that reports no version shows none, everywhere; the others still show theirs.
#[test]
fn a_server_without_a_version_shows_none() {
    let mut m = Mesh::new(3, &[]);
    for (i, node) in m.nodes.iter_mut().enumerate() {
        let v = if i == 2 {
            None
        } else {
            version(&format!("v{}", i + 1))
        };
        node.set_version(v);
    }
    m.connect(0, 1);
    m.connect(1, 2);
    m.run();
    tick_to(&mut m, 500, 3_000);
    for at in 0..3 {
        assert_eq!(
            versions(&m, at),
            [Some("v1".into()), Some("v2".into()), None],
            "at hub{}",
            at + 1
        );
    }
}

/// A rolling hot upgrade from the build before this one (protocol 2 only): every server shows every version
/// throughout, relayed ones included, and once both ends of a link run this build it moves to this build's newest
/// protocol without carrying a topology again.
#[test]
fn versions_stay_known_through_a_rolling_upgrade() {
    let mut m = mesh(3, &[0, 1, 2], &[(0, 1), (1, 2)]);
    for at in 0..3 {
        assert_eq!(versions(&m, at), all_known(3), "at hub{}", at + 1);
    }
    let mut ms = 3_500;
    for (i, v) in [(0, "v1"), (1, "v2"), (2, "v3")] {
        hot_upgrade(&mut m, i, v);
        tick_to(&mut m, ms, ms + 4_500);
        ms += 5_000;
        for at in 0..3 {
            assert_eq!(versions(&m, at), all_known(3), "at hub{}", at + 1);
        }
    }
    for (at, n) in m.nodes.iter().enumerate() {
        for l in n.snapshot().links {
            assert_eq!(
                l.protocol,
                Some(ProtocolVersion::CURRENT.0),
                "at hub{}: {l:?}",
                at + 1
            );
        }
    }
    assert!(m.closed.is_empty(), "{:?}", m.closed);
}

/// A new version (a hot upgrade to another build of the same protocol) raises the own topology's revision, so every
/// server learns it.
#[test]
fn a_changed_version_reaches_every_server() {
    let mut m = mesh(3, &[], &[(0, 1), (1, 2)]);
    // hub1's topology revision as hub3 holds it.
    let rev = |m: &Mesh| {
        let e = m.nodes[2].mesh.latest(m.nodes[0].me).expect("hub1 heard");
        e.report.as_ref().expect("a report").topology_rev
    };
    let before = rev(&m);
    hot_upgrade(&mut m, 0, "v1-next");
    tick_to(&mut m, 3_500, 6_000);
    assert!(rev(&m) > before);
    for at in 0..3 {
        assert_eq!(
            versions(&m, at)[0].as_deref(),
            Some("v1-next"),
            "at hub{}",
            at + 1
        );
    }
}
