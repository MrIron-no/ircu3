//! Operator notes of a link's stages and of the node's readiness (`node/stages.rs`).

use super::*;
use crate::frame::ProtocolVersion;

/// The notes of node `i` about links, in order.
fn link_notes(m: &Mesh, i: usize) -> Vec<MeshNote> {
    m.notes[i]
        .iter()
        .filter(|n| !matches!(n, MeshNote::Ready { .. } | MeshNote::NotReady { .. }))
        .cloned()
        .collect()
}

/// The note kinds of `notes`, without their numbers (times depend on delivery order).
fn kinds(notes: &[MeshNote]) -> Vec<&'static str> {
    notes
        .iter()
        .map(|n| match n {
            MeshNote::LinkRefused { .. } => "refused",
            MeshNote::LinkEstablished { .. } => "established",
            MeshNote::SyncedFrom { .. } => "synced from",
            MeshNote::SyncedTo { .. } => "synced to",
            MeshNote::ProtocolSwitched { .. } => "protocol",
            MeshNote::LinkClosed { .. } => "closed",
            MeshNote::Ready { .. } => "ready",
            MeshNote::NotReady { .. } => "not ready",
        })
        .collect()
}

fn synced(notes: &[MeshNote]) -> (Vec<u64>, Vec<u64>) {
    let from = notes
        .iter()
        .filter_map(|n| match n {
            MeshNote::SyncedFrom { events, .. } => Some(*events),
            _ => None,
        })
        .collect();
    let to = notes
        .iter()
        .filter_map(|n| match n {
            MeshNote::SyncedTo { events, .. } => Some(*events),
            _ => None,
        })
        .collect();
    (from, to)
}

/// A link with nothing to sync is synced both ways right after its handshake, with 0 events, each stage once.
#[test]
fn a_link_with_nothing_to_sync_is_synced_both_ways_at_the_handshake() {
    let mut m = Mesh::new(2, &[(0, 1)]);
    m.run();
    m.tick_all(500);
    m.tick_all(1_000);
    for (i, peer) in [(0, 2), (1, 1)] {
        let notes = link_notes(&m, i);
        assert_eq!(
            kinds(&notes),
            ["established", "synced from", "synced to"],
            "{notes:?}"
        );
        assert_eq!(
            notes[0],
            MeshNote::LinkEstablished {
                peer: ServerId(peer),
                protocol: ProtocolVersion::CURRENT.0,
                rules_version: m.nodes[i].state().rules_version,
                peer_ready: true,
            }
        );
        assert_eq!(
            &notes[1..],
            [
                MeshNote::SyncedFrom {
                    peer: ServerId(peer),
                    events: 0,
                    ms: 0
                },
                MeshNote::SyncedTo {
                    peer: ServerId(peer),
                    events: 0,
                    ms: 0
                },
            ]
        );
    }
}

/// Each end counts the events it lacked and the events it replayed, and notes each stage once.
#[test]
fn a_link_with_events_both_ways_notes_each_stage_once() {
    let mut m = Mesh::new(2, &[]);
    m.inject(0, 1, 11);
    m.inject(0, 2, 12);
    m.inject(1, 3, 13);
    m.connect(0, 1);
    m.run();
    for ms in (500..=4_000).step_by(500) {
        m.tick_all(ms);
    }
    let notes = link_notes(&m, 0);
    assert_eq!(kinds(&notes)[0], "established", "{notes:?}");
    assert_eq!(notes.len(), 3, "{notes:?}");
    assert_eq!(synced(&notes), (vec![1], vec![2]));
    let notes = link_notes(&m, 1);
    assert_eq!(kinds(&notes)[0], "established", "{notes:?}");
    assert_eq!(notes.len(), 3, "{notes:?}");
    assert_eq!(synced(&notes), (vec![2], vec![1]));
    for n in &m.nodes {
        let l = n.links.values().next().expect("the link");
        assert_eq!(l.stages.synced_from_ms, Some(t(20).wall_ms));
        assert_eq!(l.stages.synced_to_ms, Some(t(20).wall_ms));
    }
}

/// A new link to the same peer starts over; the old one's end is noted, without a reason when the shell reported it.
#[test]
fn a_reconnect_starts_the_stages_over() {
    let mut m = Mesh::new(2, &[(0, 1)]);
    m.run();
    m.disconnect(0, 1);
    m.inject(0, 1, 11);
    m.connect(0, 1);
    m.run();
    m.tick_all(500);
    let notes = link_notes(&m, 1);
    let mut second = kinds(&notes[4..]);
    second[1..].sort_unstable();
    assert_eq!(
        kinds(&notes[..4]),
        ["established", "synced from", "synced to", "closed"],
        "{notes:?}"
    );
    assert_eq!(
        second,
        ["established", "synced from", "synced to"],
        "{notes:?}"
    );
    assert_eq!(
        notes[3],
        MeshNote::LinkClosed {
            peer: ServerId(1),
            reason: None
        }
    );
    assert_eq!(synced(&notes), (vec![0, 1], vec![0, 0]));
}

/// A link this node closes before the handshake is noted as refused, with the reason; an established one it closes
/// as closed, with the reason.
#[test]
fn refused_handshakes_and_closed_links_carry_the_reason() {
    let mut n = node(1, 3);
    n.handle(
        t(10),
        Input::LinkUp {
            link: LinkId(1),
            peer: ServerId(9),
        },
    );
    assert_eq!(
        n.take_mesh_notes(),
        [MeshNote::LinkRefused {
            peer: ServerId(9),
            reason: "unknown server".into()
        }]
    );

    n.up_with_preamble(t(20), LinkId(2), ServerId(2));
    assert_eq!(n.take_mesh_notes(), []);
    n.handle(t(20), bytes(2, &Frame::Hello(peer_hello(3))));
    assert_eq!(
        n.take_mesh_notes(),
        [MeshNote::LinkRefused {
            peer: ServerId(2),
            reason: "hello server mismatch".into()
        }]
    );

    n.up_with_preamble(t(30), LinkId(3), ServerId(2));
    let limit = n.cfg.reachability_timeout_ms * 2;
    tick(&mut n, 31 + limit);
    assert!(n.take_mesh_notes().contains(&MeshNote::LinkRefused {
        peer: ServerId(2),
        reason: "hello timeout".into()
    }));

    let at = 40 + limit;
    n.up_with_preamble(t(at), LinkId(4), ServerId(3));
    n.handle(t(at), bytes(4, &Frame::Hello(peer_hello(3))));
    assert_eq!(
        kinds(&n.take_mesh_notes()),
        ["established", "synced from", "synced to"]
    );
    let ping = n.cfg.ping_freq_ms * 2;
    tick(&mut n, at + ping + 1);
    assert!(n.take_mesh_notes().contains(&MeshNote::LinkClosed {
        peer: ServerId(3),
        reason: Some("Ping timeout".into())
    }));
}

/// The notes of one call are taken once, and the next call starts without them.
#[test]
fn notes_are_taken_once_and_do_not_pile_up() {
    let mut n = node(1, 3);
    let up = |n: &mut Node, link| {
        n.handle(
            t(10),
            Input::LinkUp {
                link: LinkId(link),
                peer: ServerId(9),
            },
        );
    };
    up(&mut n, 1);
    up(&mut n, 2);
    assert_eq!(n.take_mesh_notes().len(), 1, "only the last call's");
    assert_eq!(n.take_mesh_notes(), []);
}

/// A node that starts alone is ready on its own log; one that joins from a ready peer is ready once it holds what
/// the peer held, after its link's stages.
#[test]
fn readiness_is_noted_alone_and_after_a_join() {
    let cfg = NodeConfig::with_defaults("hub1", ServerId(1), network(2));
    let (mut alone, _) = Node::new(cfg, Incarnation(101), t(0));
    alone.handle(
        t(5_000),
        Input::TimerFired {
            timer: TimerId::JoinGrace,
        },
    );
    assert_eq!(
        alone.take_mesh_notes(),
        [MeshNote::Ready {
            servers: 0,
            ms: 5_000,
            alone: true
        }]
    );

    let mut m = Mesh::new(2, &[]);
    m.inject(0, 1, 11);
    let cfg = NodeConfig::with_defaults("hub2", ServerId(2), network(2));
    m.nodes[1] = Node::new(cfg, Incarnation(102), t(0)).0;
    m.connect(0, 1);
    m.run();
    let notes = &m.notes[1];
    let k = kinds(notes);
    assert_eq!(k.len(), 4, "{notes:?}");
    assert_eq!(k[0], "established");
    let at = |kind| k.iter().position(|x| *x == kind).expect(kind);
    assert!(at("synced from") < at("ready"), "{notes:?}");
    assert!(at("synced to") > 0, "{notes:?}");
    assert_eq!(
        notes[at("ready")],
        MeshNote::Ready {
            servers: 1,
            ms: 20,
            alone: false
        }
    );
    assert_eq!(
        notes[0],
        MeshNote::LinkEstablished {
            peer: ServerId(1),
            protocol: ProtocolVersion::CURRENT.0,
            rules_version: m.nodes[0].state().rules_version,
            peer_ready: true,
        }
    );
    // hub1 met a joining peer.
    assert!(
        matches!(
            m.notes[0][0],
            MeshNote::LinkEstablished {
                peer_ready: false,
                ..
            }
        ),
        "{:?}",
        m.notes[0]
    );
}

/// An in-band renegotiation that moves a link up is noted once on each end.
#[test]
fn a_protocol_switch_is_noted_once() {
    let upgraded = ProtocolRange {
        min: ProtocolVersion::V1,
        max: ProtocolVersion::TEST_NEXT,
    };
    let mut m = Mesh::new(2, &[(0, 1)]);
    m.run();
    for n in &mut m.nodes {
        let blob = ircu3_core::encoding::encode(&*n);
        *n = ircu3_core::encoding::decode(&blob).expect("the handover decodes");
        n.set_protocols(upgraded);
    }
    m.notes = vec![Vec::new(); 2];
    for ms in (500..=6_000).step_by(500) {
        m.tick_all(ms);
    }
    for (i, peer) in [(0, 2), (1, 1)] {
        assert_eq!(
            link_notes(&m, i),
            [MeshNote::ProtocolSwitched {
                peer: ServerId(peer),
                protocol: ProtocolVersion::TEST_NEXT.0
            }],
            "node {i}"
        );
    }
}

/// A link of a build of protocol 1 or 2 that moves up to this build's protocol 3 in-band is noted once on each end,
/// with 3, although the switch to 3 also sends the message stream positions on the link.
#[test]
fn a_switch_up_to_protocol_3_is_noted_once() {
    for old in [ProtocolVersion::V1, ProtocolVersion::V2] {
        let mut m = Mesh::new(2, &[]);
        for n in &mut m.nodes {
            n.set_protocols(ProtocolRange {
                min: ProtocolVersion::V1,
                max: old,
            });
        }
        m.connect(0, 1);
        m.run();
        for n in &mut m.nodes {
            let blob = ircu3_core::encoding::encode(&*n);
            *n = ircu3_core::encoding::decode(&blob).expect("the handover decodes");
            n.set_protocols(ProtocolRange::BUILD);
        }
        m.notes = vec![Vec::new(); 2];
        for ms in (500..=6_000).step_by(500) {
            m.tick_all(ms);
        }
        for (i, peer) in [(0, 2), (1, 1)] {
            assert_eq!(
                link_notes(&m, i),
                [MeshNote::ProtocolSwitched {
                    peer: ServerId(peer),
                    protocol: ProtocolVersion::V3.0
                }],
                "from {old}, node {i}"
            );
        }
        assert_eq!(m.kinds_in[0].get(&14), Some(&1), "from {old}");
        assert_eq!(m.kinds_in[1].get(&14), Some(&1), "from {old}");
    }
}
