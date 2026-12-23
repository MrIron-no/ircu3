//! Server versions (`frame::Topology::version`, mesh protocol 2): each server's version string reaches every other
//! server through the beacon digests' topologies, over protocol 2 links only. A server of protocol 1, or one heard
//! only over protocol 1 links, shows none; a link that moves to protocol 2 carries every topology again, and a held
//! topology without a version takes the same revision's with one.

use super::*;
use crate::frame::ProtocolVersion;
use crate::summary::summarize;

/// The build before this one: protocol 1 only.
const OLD: ProtocolRange = ProtocolRange {
    min: ProtocolVersion::V1,
    max: ProtocolVersion::V1,
};

fn version(s: &str) -> Option<ServerVersion> {
    Some(ServerVersion::new(s).expect("a valid version"))
}

/// `n` members named hubN, each reporting `v<N>`, the nodes in `old` speaking protocol 1 only, linked along `edges`,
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
fn every_server_learns_every_version_over_protocol_2() {
    let m = mesh(3, &[], &[(0, 1), (1, 2)]);
    for at in 0..3 {
        assert_eq!(versions(&m, at), all_known(3), "at hub{}", at + 1);
    }
}

/// hub3 runs the build before this one: its links speak protocol 1, which carries no version. Nobody shows hub3's,
/// hub3 shows only its own, and hub1 and hub2, linked to each other at protocol 2, show each other's.
#[test]
fn a_protocol_1_server_shows_none() {
    let m = mesh(3, &[2], &[(0, 1), (0, 2), (1, 2)]);
    for at in 0..2 {
        assert_eq!(
            versions(&m, at),
            [Some("v1".into()), Some("v2".into()), None],
            "at hub{}",
            at + 1
        );
    }
    assert_eq!(versions(&m, 2), [None, None, Some("v3".into())]);
}

/// hub1 and hub3 hear each other through hub2, a protocol 1 server, only: neither knows the other's version, until a
/// direct link brings it.
#[test]
fn a_version_heard_over_protocol_1_only_is_unknown() {
    let mut m = mesh(3, &[1], &[(0, 1), (1, 2)]);
    assert_eq!(versions(&m, 0), [Some("v1".into()), None, None]);
    assert_eq!(versions(&m, 2), [None, None, Some("v3".into())]);
    m.connect(0, 2);
    m.run();
    tick_to(&mut m, 3_500, 6_000);
    assert_eq!(
        versions(&m, 0),
        [Some("v1".into()), None, Some("v3".into())]
    );
    assert_eq!(
        versions(&m, 2),
        [Some("v1".into()), None, Some("v3".into())]
    );
}

/// Two paths from hub3 to hub1: through hub2, a protocol 1 server, and through hub4. Whichever brings a topology
/// first, the one with the version replaces it (the same revision), and goes on to every link again: every server
/// of this build shows every version of this build.
#[test]
fn a_topology_heard_first_without_its_version_takes_it_from_another_path() {
    let m = mesh(4, &[1], &[(0, 1), (1, 2), (0, 3), (3, 2)]);
    let expect = [
        Some("v1".into()),
        None,
        Some("v3".into()),
        Some("v4".into()),
    ];
    for at in [0, 2, 3] {
        assert_eq!(versions(&m, at), expect, "at hub{}", at + 1);
    }
}

/// A rolling hot upgrade from protocol 1: a link moves to this build's newest protocol (2 or later, which carry
/// versions) once both its ends run this build, and then
/// carries every topology again, so after the last upgrade every server shows every version.
#[test]
fn a_rolling_upgrade_to_protocol_2_brings_every_version() {
    let mut m = mesh(3, &[0, 1, 2], &[(0, 1), (0, 2), (1, 2)]);
    for at in 0..3 {
        let mut own = vec![None; 3];
        own[at] = Some(format!("v{}", at + 1));
        assert_eq!(versions(&m, at), own, "only its own at hub{}", at + 1);
    }
    hot_upgrade(&mut m, 0, "v1");
    tick_to(&mut m, 3_500, 10_000);
    assert_eq!(
        versions(&m, 1),
        [None, Some("v2".into()), None],
        "hub1-hub2 is at 1"
    );
    hot_upgrade(&mut m, 1, "v2");
    tick_to(&mut m, 10_500, 15_000);
    assert_eq!(
        versions(&m, 0),
        [Some("v1".into()), Some("v2".into()), None]
    );
    assert_eq!(
        versions(&m, 1),
        [Some("v1".into()), Some("v2".into()), None]
    );
    hot_upgrade(&mut m, 2, "v3");
    tick_to(&mut m, 15_500, 20_000);
    for at in 0..3 {
        assert_eq!(versions(&m, at), all_known(3), "at hub{}", at + 1);
        for l in m.nodes[at].snapshot().links {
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
