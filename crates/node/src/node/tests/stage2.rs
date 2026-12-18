//! Stage 2 of a soft split (split-semantics.md, "Soft split"): the `Netsplit` after twice `ping_freq` of silence,
//! by the side's leader only and never while the server is heard; and at once for a server that said it shuts down.

use super::*;

/// Every pair of `0..n`.
fn full_edges(n: usize) -> Vec<(usize, usize)> {
    (0..n)
        .flat_map(|a| (a + 1..n).map(move |b| (a, b)))
        .collect()
}

/// Three fully meshed nodes with a 1 s reachability timeout, a 300 ms partition settle time and a `ping_freq` of
/// 5 s (the `Netsplit` after 10 s of silence), each with a user (`u1`..`u3`, sessions 1..3), ticked to a settled
/// mesh.
fn stage2_mesh(edit: impl Fn(&mut NodeConfig)) -> Mesh {
    let mut m = Mesh::new_with(3, &full_edges(3), |c| {
        c.heartbeat_interval_ms = 100;
        c.reachability_timeout_ms = 1_000;
        c.partition_settle_ms = 300;
        c.merge_settle_ms = 300;
        c.ping_freq_ms = 5_000;
        edit(c);
    });
    m.allow_close = true;
    m.run();
    for i in 0..3 {
        let at = m.now_ms;
        m.inject_op(i, 1, connect(i as u8 + 1, &format!("u{}", i + 1)), at);
    }
    m.run();
    ticks(&mut m, &[0, 1, 2], 1_000);
    m
}

/// Ticks the nodes `alive` every 100 ms for `ms`.
fn ticks(m: &mut Mesh, alive: &[usize], ms: u64) {
    let end = m.now_ms + ms;
    while m.now_ms < end {
        m.now_ms += 100;
        let at = m.now_ms;
        for &i in alive {
            let out = tick(&mut m.nodes[i], at);
            m.absorb(i, out);
        }
        m.run();
    }
}

fn netsplits(n: &Node) -> Vec<&Event> {
    n.own
        .created
        .iter()
        .filter(|e| matches!(e.payload, Payload::Netsplit { .. }))
        .collect()
}

fn has_u3(m: &Mesh, i: usize) -> bool {
    m.nodes[i].state().users.contains_key(&sid(3))
}

/// hub3 goes silent (a black hole: its links stay up, nothing arrives). It is partitioned off within about a second
/// and stays soft (its user shown) until hub1, the side's leader, has not heard it for 10 s; hub2 emits nothing.
#[test]
fn the_netsplit_comes_from_the_leader_after_twice_ping_freq_of_silence() {
    let mut m = stage2_mesh(|_| {});
    let silent_from = m.now_ms;
    m.block(0, 2);
    m.block(1, 2);
    ticks(&mut m, &[0, 1, 2], 2_000);
    for i in [0, 1] {
        assert!(
            m.nodes[i].state().soft_split.contains_key(&ServerId(3)),
            "node {i}: soft"
        );
        assert!(has_u3(&m, i), "node {i}: shown");
    }
    let countdown = m.nodes[0].soft_split()[0].netsplit_in_ms.expect("timer");
    assert!((7_500..=8_500).contains(&countdown), "{countdown}");
    let mut at = None;
    while at.is_none() {
        ticks(&mut m, &[0, 1, 2], 100);
        if !has_u3(&m, 0) {
            at = Some(m.now_ms);
        }
        assert!(m.now_ms < silent_from + 12_000, "no Netsplit");
    }
    let at = at.expect("netsplit");
    // hub3's last beacon arrived just before the block.
    assert!(at >= silent_from + 10_000, "{at}");
    assert_eq!(netsplits(&m.nodes[0]).len(), 1);
    assert!(netsplits(&m.nodes[1]).is_empty(), "only the leader");
    assert!(!has_u3(&m, 1));
}

/// A soft server that is heard again but not merged back yet (here: a long merge settle time) is never due, however
/// long the heal takes.
#[test]
fn a_soft_server_heard_again_is_never_split_off() {
    let mut m = stage2_mesh(|c| {
        c.merge_settle_ms = 14_000;
        c.ping_freq_ms = 8_000;
    });
    m.block(0, 2);
    m.block(1, 2);
    ticks(&mut m, &[0, 1, 2], 2_000);
    assert!(m.nodes[0].state().soft_split.contains_key(&ServerId(3)));
    m.unblock(0, 2);
    m.unblock(1, 2);
    ticks(&mut m, &[0, 1, 2], 1_000);
    assert_eq!(
        m.nodes[0].soft_split()[0].netsplit_in_ms,
        Some(16_000),
        "heard: the full time"
    );
    ticks(&mut m, &[0, 1, 2], 20_000);
    for i in 0..3 {
        assert!(netsplits(&m.nodes[i]).is_empty(), "node {i}");
        assert!(m.nodes[i].state().soft_split.is_empty(), "node {i}: merged");
        assert!(has_u3(&m, i));
    }
    m.assert_converged();
}

/// A server that shuts down says goodbye (`Frame::Bye` "shutdown") on its links: its neighbours, leader or not,
/// split it off as soon as their side has partitioned it off. A link that merely drops does not.
#[test]
fn a_server_that_said_goodbye_is_split_off_at_its_partition() {
    let mut m = stage2_mesh(|c| c.ping_freq_ms = 60_000);
    let at = m.now_ms;
    let out = m.nodes[2].handle(t(at), Input::Shutdown);
    m.absorb(2, out);
    m.run();
    assert!(
        m.nodes[2].links.is_empty(),
        "the neighbours closed the links"
    );
    m.block(0, 2);
    m.block(1, 2);
    ticks(&mut m, &[0, 1], 3_000);
    for i in [0, 1] {
        assert!(!has_u3(&m, i), "node {i}: split off");
    }
    assert!(!netsplits(&m.nodes[0]).is_empty() || !netsplits(&m.nodes[1]).is_empty());
    // Its links refuse to come up again: it is shutting down.
    let out = m.nodes[2].handle(
        t(m.now_ms),
        Input::LinkUp {
            link: LinkId(99),
            peer: ServerId(1),
        },
    );
    assert_eq!(closes(&out), vec![(LinkId(99), "shutting down".into())]);
}

#[test]
fn a_dropped_link_without_goodbye_leaves_the_server_soft() {
    let mut m = stage2_mesh(|c| c.ping_freq_ms = 60_000);
    m.block(0, 2);
    m.block(1, 2);
    ticks(&mut m, &[0, 1], 3_000);
    for i in [0, 1] {
        assert!(has_u3(&m, i), "node {i}: still shown");
        assert!(netsplits(&m.nodes[i]).is_empty());
    }
}
