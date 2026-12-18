//! Messages of a server in the soft split (split-semantics.md, "Soft split"; `msgbuf.rs`, "Holds"): held past the
//! gap and dependency timeouts until the heal and released in order with what they depend on, dropped and counted
//! at the `Netsplit`, and bounded by the hold cap.

use crate::io::{Counters, Message, MsgKind, MsgTarget};

use super::*;

/// Every pair of `0..n`.
fn full_edges(n: usize) -> Vec<(usize, usize)> {
    (0..n)
        .flat_map(|a| (a + 1..n).map(move |b| (a, b)))
        .collect()
}

/// Three fully meshed nodes whose reachability timeout (1 s) is longer than the partition settle time (300 ms), so
/// a link that lags for under 2 s (the link idle timeout) gets its far side partitioned off while it stays up. The
/// `Netsplit` is held back and the message timeouts are short (200 and 500 ms), far below what a heal takes.
fn soft_mesh(edit: impl Fn(&mut NodeConfig)) -> Mesh {
    let mut m = Mesh::new_with(3, &full_edges(3), |c| {
        c.heartbeat_interval_ms = 100;
        c.reachability_timeout_ms = 1_000;
        c.partition_settle_ms = 300;
        c.netsplit_delay_ms = Some(u64::MAX);
        c.msg_gap_timeout_ms = 200;
        c.msg_dep_timeout_ms = 500;
        edit(c);
    });
    m.run();
    ticks(&mut m, 2_000);
    m
}

/// Ticks every node every 100 ms for `ms`.
fn ticks(m: &mut Mesh, ms: u64) {
    let end = m.now_ms + ms;
    while m.now_ms < end {
        let at = m.now_ms + 100;
        m.tick_all(at);
    }
}

/// hub3 hosts u3; its links lag until hub1 holds it in the soft split. Returns with the links still paused.
fn lag_hub3(m: &mut Mesh) {
    let at = m.now_ms;
    m.inject_op(2, 1, connect(3, "u3"), at);
    m.run();
    ticks(m, 200);
    m.pause(0, 2);
    m.pause(1, 2);
}

/// Ticks until hub1 holds hub3 in the soft split (at most 1.7 s, under the link idle timeout).
fn until_soft(m: &mut Mesh) {
    let end = m.now_ms + 1_700;
    while !m.nodes[0].state().soft_split.contains_key(&ServerId(3)) {
        assert!(m.now_ms < end, "hub3 never became soft on hub1");
        let at = m.now_ms + 100;
        m.tick_all(at);
    }
}

/// u3 (on hub3) sends `text` to `#c`.
fn send(m: &mut Mesh, text: &str, size: usize) {
    let out = m.nodes[2].handle(
        t(m.now_ms),
        Input::SendMessage {
            from: sid(3),
            target: MsgTarget::Channel("#c".into()),
            kind: MsgKind::Privmsg,
            text: format!("{text}{}", "x".repeat(size.saturating_sub(text.len()))),
            tags: BTreeMap::new(),
        },
    );
    m.absorb(2, out);
}

/// The texts node `i` delivered from hub3, in order (their `x` padding cut).
fn from_hub3(m: &Mesh, i: usize) -> Vec<String> {
    m.delivered[i]
        .iter()
        .filter(|d: &&Message| d.origin.server == ServerId(3))
        .map(|d| d.text.trim_end_matches('x').to_string())
        .collect()
}

fn counters(m: &Mesh, i: usize) -> Counters {
    m.nodes[i].snapshot().counters
}

/// Messages of a soft server wait past the gap and dependency timeouts and come at the heal, after the state change
/// they depend on and in order.
#[test]
fn messages_of_a_soft_server_wait_for_the_heal_and_come_in_order() {
    let mut m = soft_mesh(|_| {});
    lag_hub3(&mut m);
    // u3 changes its nick, then sends: the messages depend on the NICK, which hub1 holds as foreign once it has
    // partitioned hub3 off.
    let at = m.now_ms;
    m.inject_op(
        2,
        2,
        InjectOp::NickChange {
            session: sid(3),
            nick: "u3b".into(),
        },
        at,
    );
    for text in ["one", "two", "three"] {
        send(&mut m, text, 0);
    }
    until_soft(&mut m);
    m.resume(0, 2);
    m.resume(1, 2);
    // Arrived, held well past both timeouts: hub3 is shown to clients but not visible here until the heal.
    ticks(&mut m, 1_000);
    for i in [0, 1] {
        assert_eq!(from_hub3(&m, i), Vec::<String>::new(), "node {i}");
        assert_eq!(m.nodes[i].state().users[&sid(3)].nick, "u3", "node {i}");
        assert!(m.nodes[i].shown().contains(&ServerId(3)), "node {i}");
        assert!(!m.nodes[i].visible().contains(&ServerId(3)), "node {i}");
    }
    ticks(&mut m, 6_000);
    for i in [0, 1] {
        assert!(m.nodes[i].state().soft_split.is_empty(), "node {i} healed");
        assert_eq!(m.nodes[i].state().users[&sid(3)].nick, "u3b", "node {i}");
        assert_eq!(from_hub3(&m, i), ["one", "two", "three"], "node {i}");
        let c = counters(&m, i);
        assert_eq!(
            (
                c.msg_gaps_skipped,
                c.msg_dep_timeouts,
                c.msg_hidden_timeouts,
                c.msg_hold_dropped,
                c.msg_hold_overflow
            ),
            (0, 0, 0, 0, 0),
            "node {i}"
        );
    }
    m.assert_converged();
}

/// The `Netsplit` ends the hold: what it held is dropped and counted, and none of it comes after the heal.
#[test]
fn held_messages_are_dropped_and_counted_at_the_netsplit() {
    let mut m = soft_mesh(|_| {});
    lag_hub3(&mut m);
    for text in ["one", "two"] {
        send(&mut m, text, 0);
    }
    until_soft(&mut m);
    m.resume(0, 2);
    m.resume(1, 2);
    ticks(&mut m, 200);
    assert_eq!(m.nodes[0].footprint().msgbuf, 2);
    for i in [0, 1] {
        let mut cfg = m.nodes[i].config().clone();
        cfg.netsplit_delay_ms = Some(0);
        m.nodes[i].replace_config(cfg);
    }
    ticks(&mut m, 200);
    for i in [0, 1] {
        assert!(!m.nodes[i].shown().contains(&ServerId(3)), "node {i}");
        assert_eq!(counters(&m, i).msg_hold_dropped, 2, "node {i}");
        assert_eq!(m.nodes[i].footprint().msgbuf, 0, "node {i}");
    }
    ticks(&mut m, 6_000);
    for i in [0, 1] {
        assert!(
            m.nodes[i].visible().contains(&ServerId(3)),
            "node {i} healed"
        );
        assert_eq!(from_hub3(&m, i), Vec::<String>::new(), "node {i}");
    }
    // Later messages flow as usual.
    send(&mut m, "four", 0);
    m.run();
    for i in [0, 1] {
        assert_eq!(from_hub3(&m, i), ["four"], "node {i}");
    }
}

/// Past the hold cap a soft server's oldest messages are dropped and counted, the first drop of the hold is reported
/// once (`Output::HeldMessagesDropped`), and the newest come at the heal.
#[test]
fn a_soft_server_past_the_hold_cap_loses_its_oldest() {
    let size = 400;
    let mut m = soft_mesh(|c| c.msg_hold_max_bytes = 3 * 400);
    lag_hub3(&mut m);
    for text in ["one", "two", "three", "four", "five"] {
        send(&mut m, text, size);
    }
    until_soft(&mut m);
    m.resume(0, 2);
    m.resume(1, 2);
    ticks(&mut m, 200);
    for i in [0, 1] {
        assert_eq!(counters(&m, i).msg_hold_overflow, 2, "node {i}");
        assert_eq!(
            m.held_dropped[i],
            vec![Output::HeldMessagesDropped {
                server: ServerId(3),
                dropped: 1,
                cap_bytes: 3 * 400,
            }],
            "node {i}"
        );
    }
    ticks(&mut m, 6_000);
    for i in [0, 1] {
        assert_eq!(from_hub3(&m, i), ["three", "four", "five"], "node {i}");
        assert_eq!(m.held_dropped[i].len(), 1, "reported once, node {i}");
    }
}
