//! Flooded client messages in the simulated mesh: no delivery across a split
//! (no retransmission), at most once per node, FIFO per origin.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_node::io::{Input, Message, MsgKind, MsgTarget};
use ircu3_sim::World;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

const NAMES: [&str; 4] = ["a", "b", "c", "d"];

fn mesh4(seed: u64) -> World {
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
    let mut w = World::from_topology(seed, members, links);
    w.run_for_ms(1_000);
    w
}

fn send(w: &mut World, name: &str, text: &str) {
    let input = Input::SendMessage {
        from: SessionId(1),
        target: MsgTarget::Channel("#c".into()),
        kind: MsgKind::Privmsg,
        text: text.into(),
        tags: BTreeMap::new(),
    };
    w.input(name, input).expect("known node");
}

fn texts(w: &World, name: &str) -> BTreeSet<String> {
    w.delivered(name).iter().map(|m| m.text.clone()).collect()
}

/// Every node delivered each msgid at most once, and each origin's messages in `msg_seq` order.
fn assert_at_most_once_and_fifo(w: &World) {
    for name in NAMES {
        let delivered: &[Message] = w.delivered(name);
        let ids: BTreeSet<String> = delivered.iter().map(Message::msgid).collect();
        assert_eq!(
            ids.len(),
            delivered.len(),
            "{name} delivered a message twice"
        );
        let mut last: BTreeMap<_, u64> = BTreeMap::new();
        for m in delivered {
            let prev = last.insert(m.origin, m.msg_seq).unwrap_or(0);
            assert!(m.msg_seq > prev, "{name}: {} after seq {prev}", m.msgid());
        }
    }
}

#[test]
fn messages_reach_every_node_once() {
    let mut w = mesh4(1);
    send(&mut w, "a", "one");
    send(&mut w, "c", "two");
    w.run_for_ms(1_000);
    for name in NAMES {
        assert_eq!(
            texts(&w, name),
            BTreeSet::from(["one".to_string(), "two".to_string()]),
            "{name}"
        );
    }
    assert_at_most_once_and_fifo(&w);
}

#[test]
fn messages_sent_during_a_split_are_not_delivered_across_it() {
    let mut w = mesh4(2);
    w.partition(&[
        vec!["a".to_string(), "b".to_string()],
        vec!["c".to_string(), "d".to_string()],
    ]);
    w.run_for_ms(3_000);
    send(&mut w, "a", "left");
    send(&mut w, "d", "right");
    w.run_for_ms(1_000);
    w.heal();
    w.run_for_ms(10_000);
    // Lost across the split for good: there is no retransmission on heal.
    for (name, want) in [("a", "left"), ("b", "left"), ("c", "right"), ("d", "right")] {
        assert_eq!(
            texts(&w, name),
            BTreeSet::from([want.to_string()]),
            "{name}"
        );
    }
    // After the heal messages flow everywhere again: a receiver that never saw an origin
    // starts at the first message it sees from it.
    send(&mut w, "a", "after");
    send(&mut w, "d", "after-d");
    w.run_for_ms(3_000);
    for name in NAMES {
        let got = texts(&w, name);
        assert!(
            got.contains("after") && got.contains("after-d"),
            "{name}: {got:?}"
        );
    }
    assert_at_most_once_and_fifo(&w);
}

#[test]
fn random_sends_under_flaps_are_delivered_at_most_once_in_order() {
    for seed in 0..20u64 {
        let mut w = mesh4(100 + seed);
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let mut sent: BTreeMap<&str, usize> = BTreeMap::new();
        for step in 0..60 {
            let from = NAMES[rng.random_range(0..NAMES.len())];
            send(&mut w, from, &format!("{seed}-{step}"));
            *sent.entry(from).or_default() += 1;
            match rng.random_range(0..10u32) {
                0 => {
                    let a = NAMES[rng.random_range(0..NAMES.len())];
                    let b = NAMES[rng.random_range(0..NAMES.len())];
                    if a != b {
                        w.link_down(a, b);
                    }
                }
                1 => w.heal(),
                _ => {}
            }
            w.run_for_ms(rng.random_range(1..200u64));
        }
        w.heal();
        w.run_for_ms(15_000);
        assert_at_most_once_and_fifo(&w);
        // Own messages are always delivered locally, whatever the links do.
        for (i, name) in NAMES.iter().enumerate() {
            let own = w
                .delivered(name)
                .iter()
                .filter(|m| m.origin.server == ServerId(i as u32 + 1))
                .count();
            assert_eq!(
                own,
                sent.get(name).copied().unwrap_or(0),
                "seed {seed}: {name}"
            );
        }
    }
}
