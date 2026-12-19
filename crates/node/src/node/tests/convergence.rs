//! Multi-node convergence.

use super::*;

// ---- Multi-node convergence ----

#[test]
fn nick_collision_resolves_identically_on_two_nodes() {
    let mut m = Mesh::new(2, &[(0, 1)]);
    m.run();
    // Both claim "alice" before hearing of each other, in the same second and as different users: the nick
    // collision kills both everywhere (`m_nick.c` 446-497).
    m.inject_op(0, 1, connect(1, "alice"), 10);
    m.inject_op(1, 1, connect(2, "ALICE"), 10);
    assert_ne!(
        m.nodes[0].snapshot().state_hash,
        m.nodes[1].snapshot().state_hash,
        "differ before the exchange"
    );
    m.run();
    m.assert_converged();
    let state = m.nodes[0].snapshot().state;
    assert_eq!(state.nicks.get("alice"), None);
    assert!(state.users.is_empty());
    // hub2 applied its own claim first and had to rewind.
    assert!(m.nodes[1].snapshot().counters.rewinds > 0);
}

#[test]
fn late_event_rewinds_and_all_nodes_converge() {
    let mut m = Mesh::new(3, &[(0, 1), (1, 2), (0, 2)]);
    m.run();
    // hub1 claims first (earliest stamp), but its frames are delivered last.
    m.inject_op(0, 1, connect(1, "alice"), 10);
    m.inject_op(0, 2, InjectOp::Probe { value: 1 }, 11);
    m.inject_op(1, 1, connect(2, "alice"), 30);
    m.inject_op(2, 1, connect(3, "alice"), 40);
    m.inject_op(
        2,
        2,
        InjectOp::NickChange {
            session: sid(3),
            nick: "carol".into(),
        },
        41,
    );
    m.run_deferring(0);
    m.assert_converged();
    let snap = m.nodes[2].snapshot();
    // hub1's and hub2's claims collide in the same second (both killed); hub3's comes after, finds the nick free and
    // then changes it.
    assert_eq!(snap.state.nicks.get("alice"), None);
    assert_eq!(snap.state.nicks.get("carol"), Some(&sid(3)));
    assert_eq!(snap.state.users.len(), 1);
    assert!(snap.state.probes.contains(&(origin(1), 1)));
    for i in [1, 2] {
        let c = m.nodes[i].snapshot().counters;
        assert!(c.rewinds > 0, "node {i} rewound for the late event");
        assert!(c.rewound_events > 0, "node {i}");
    }
    for n in &m.nodes {
        assert_eq!(n.snapshot().seq_vector.values().sum::<u64>(), 5);
    }
}

#[test]
fn state_hash_equal_after_convergence_and_differs_before() {
    let mut m = Mesh::new(3, &[(0, 1), (1, 2)]);
    m.run();
    m.inject_op(0, 1, connect(1, "a"), 10);
    m.inject_op(2, 1, InjectOp::Probe { value: 4 }, 12);
    let hashes: Vec<String> = m.nodes.iter().map(|n| n.snapshot().state_hash).collect();
    assert_ne!(hashes[0], hashes[1]);
    assert_ne!(hashes[0], hashes[2]);
    assert_ne!(hashes[1], hashes[2]);
    m.run();
    m.assert_converged();
}
