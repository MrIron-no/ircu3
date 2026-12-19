use rand::RngExt;

use super::*;

const MS: u64 = 1_000_000;
const QUIET_BUDGET: u64 = 60_000 * MS;

fn members(names: &[&str]) -> Vec<(String, ServerId)> {
    names
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect()
}

fn links(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn mesh3(seed: u64) -> World {
    World::from_topology(
        seed,
        members(&["a", "b", "c"]),
        links(&[("a", "b"), ("a", "c"), ("b", "c")]),
    )
}

fn pair(seed: u64) -> World {
    World::from_topology(seed, members(&["a", "b"]), links(&[("a", "b")]))
}

fn has_probe(w: &World, name: &str, value: u64) -> bool {
    w.snapshot(name)
        .expect("alive")
        .state
        .probes
        .iter()
        .any(|&(_, v)| v == value)
}

fn established(w: &World, name: &str) -> Vec<LinkId> {
    w.snapshot(name)
        .expect("alive")
        .links
        .iter()
        .filter(|l| l.established)
        .map(|l| l.link)
        .collect()
}

/// A small randomized scenario: probes at random nodes and times plus a link flap.
fn scenario(seed: u64) -> [u8; 32] {
    let mut w = mesh3(seed);
    let mut wl = ChaCha8Rng::seed_from_u64(seed ^ 0x5eed);
    let names = ["a", "b", "c"];
    for i in 0..20 {
        let n = names[wl.random_range(0..3usize)];
        w.inject(n, InjectOp::Probe { value: i })
            .expect("known node");
        w.run_for_ms(wl.random_range(0..30));
        if i == 10 {
            w.link_down("a", "b");
        }
        if i == 14 {
            w.link_up("a", "b");
        }
    }
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.trace_hash()
}

#[test]
fn same_seed_same_trace_hash() {
    assert_eq!(scenario(42), scenario(42));
}

#[test]
fn different_seed_different_trace() {
    assert_ne!(scenario(1), scenario(2));
}

#[test]
fn determinism_across_50_seeds() {
    for seed in 0..50 {
        assert_eq!(scenario(seed), scenario(seed), "seed {seed}");
    }
}

#[test]
fn world_starts_at_reference_time_with_links_up() {
    let mut w = mesh3(0);
    assert_eq!(w.now().wall_ms, World::START_WALL_MS);
    assert_eq!(w.now().mono_ns, 0);
    assert_eq!(w.node_names(), vec!["a", "b", "c"]);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    for n in ["a", "b", "c"] {
        assert_eq!(established(&w, n).len(), 2, "{n}");
    }
}

#[test]
fn probe_reaches_all_nodes_in_3_node_mesh() {
    let mut w = mesh3(3);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let r = w.inject("b", InjectOp::Probe { value: 77 }).expect("known");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    for n in ["a", "b", "c"] {
        assert!(has_probe(&w, n, 77), "{n} lacks the probe");
    }
    let origin = w.snapshot("b").expect("alive").seq_vector;
    assert_eq!(origin.len(), 1);
    assert!(matches!(
        w.inject_outcome(r),
        Some(InjectOutcome::Confirmed { seq: 1, .. })
    ));
    assert!(
        w.outputs_for(r)
            .iter()
            .any(|o| matches!(o, Output::Created { .. }))
    );
    assert_eq!(w.created_events().len(), 1);
}

#[test]
fn probe_propagates_along_5_node_line() {
    let names = ["n1", "n2", "n3", "n4", "n5"];
    let mut w = World::from_topology(
        9,
        members(&names),
        links(&[("n1", "n2"), ("n2", "n3"), ("n3", "n4"), ("n4", "n5")]),
    );
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.inject("n1", InjectOp::Probe { value: 1 }).expect("known");
    w.inject("n3", InjectOp::Probe { value: 3 }).expect("known");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    for n in names {
        assert!(has_probe(&w, n, 1), "{n} lacks probe 1");
        assert!(has_probe(&w, n, 3), "{n} lacks probe 3");
    }
}

#[test]
fn link_down_discards_in_flight_bytes() {
    let mut w = pair(5);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.inject("a", InjectOp::Probe { value: 5 }).expect("known");
    assert_eq!(w.in_flight(), 1, "the event frame is on the wire");
    let delivered_before = w.log.len();
    w.link_down("a", "b");
    assert_eq!(w.in_flight(), 0);
    assert!(
        w.queue
            .values()
            .all(|s| !matches!(s, Scheduled::Bytes { .. }))
    );
    // Both sides saw LinkDown, immediately.
    let downs: Vec<&str> = w.log[delivered_before..]
        .iter()
        .filter(|(_, _, i)| matches!(i, Input::LinkDown { .. }))
        .map(|(_, n, _)| n.as_str())
        .collect();
    assert_eq!(downs, vec!["a", "b"]);
    w.run_for_ms(1_000);
    assert!(!has_probe(&w, "b", 5));
    assert!(established(&w, "a").is_empty());
    assert!(established(&w, "b").is_empty());
}

#[test]
fn link_up_after_down_rehandshakes_and_probes_flow() {
    let mut w = pair(6);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let old = established(&w, "a");
    w.link_down("a", "b");
    w.inject("a", InjectOp::Probe { value: 1 }).expect("known");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    assert!(!has_probe(&w, "b", 1));
    w.link_up("a", "b");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let new = established(&w, "a");
    assert_eq!(new.len(), 1);
    assert_ne!(new, old, "a fresh LinkId per connection");
    assert_eq!(established(&w, "b").len(), 1);
    // Seq 1 was created while the link was down; the relink's Hello replay delivered it.
    assert!(has_probe(&w, "b", 1));
    w.inject("a", InjectOp::Probe { value: 2 }).expect("known");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    assert!(has_probe(&w, "b", 2));
    let a = w.snapshot("a").expect("alive");
    let a_origin = OriginId {
        server: a.server_id,
        incarnation: a.incarnation,
    };
    assert_eq!(a.seq_vector.get(&a_origin), Some(&2));
    let b = w.snapshot("b").expect("alive");
    assert_eq!(b.seq_vector.get(&a_origin), Some(&2));
    assert_eq!(b.state, a.state);
}

#[test]
fn partition_then_heal_converges_in_3_node_mesh() {
    let mut w = mesh3(8);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.partition(&[vec!["a".into(), "b".into()], vec!["c".into()]]);
    for v in 0..5 {
        w.inject("a", InjectOp::Probe { value: v }).expect("known");
        w.inject("c", InjectOp::Probe { value: 100 + v })
            .expect("known");
        w.run_for_ms(20);
    }
    assert!(w.run_until_quiet(QUIET_BUDGET));
    assert!(!has_probe(&w, "c", 0));
    assert!(!has_probe(&w, "b", 100));
    w.heal();
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let a = w.snapshot("a").expect("alive");
    for n in ["b", "c"] {
        let s = w.snapshot(n).expect("alive");
        assert_eq!(s.seq_vector, a.seq_vector, "{n}");
        assert_eq!(s.state_hash, a.state_hash, "{n}");
    }
    assert_eq!(a.state.probes.len(), 10);
}

#[test]
fn fifo_preserved_per_direction_under_random_latency() {
    for seed in 0..64 {
        let mut w = pair(seed);
        assert!(w.run_until_quiet(QUIET_BUDGET));
        let mut wl = ChaCha8Rng::seed_from_u64(seed);
        for v in 0..30 {
            w.inject("a", InjectOp::Probe { value: v }).expect("known");
            w.inject("b", InjectOp::Probe { value: 100 + v })
                .expect("known");
            w.run_until(w.now().mono_ns + wl.random_range(0..5 * MS));
        }
        assert!(w.run_until_quiet(QUIET_BUDGET));
        // Each receiving link's stream decodes cleanly and carries the peer's events in
        // ascending seq (send order).
        let mut decoders: BTreeMap<LinkId, ircu3_node::frame::FrameDecoder> = BTreeMap::new();
        let mut seqs: BTreeMap<LinkId, Vec<u64>> = BTreeMap::new();
        for (_, _, input) in &w.log {
            if let Input::Bytes { link, data } = input {
                let d = decoders.entry(*link).or_default();
                d.push(data);
                while let Some(frame) = next_link_frame(d) {
                    if let ircu3_node::frame::Frame::Event(ev) = frame {
                        seqs.entry(*link).or_default().push(ev.seq);
                    }
                }
            }
        }
        assert_eq!(seqs.len(), 2, "seed {seed}");
        for s in seqs.values() {
            assert_eq!(s, &(1..=30).collect::<Vec<_>>(), "seed {seed}");
        }
        for n in ["a", "b"] {
            assert_eq!(established(&w, n).len(), 1, "seed {seed} {n}");
        }
        for v in 0..30 {
            assert!(has_probe(&w, "b", v), "seed {seed}");
            assert!(has_probe(&w, "a", 100 + v), "seed {seed}");
        }
    }
}

#[test]
fn fifo_schedule_order_matches_send_order() {
    // Direct check on the wire: chunks sent back-to-back towards b are delivered in send
    // order even when a later chunk draws a shorter latency.
    for seed in 0..64 {
        let mut w = pair(seed);
        assert!(w.run_until_quiet(QUIET_BUDGET));
        for v in 0..20 {
            w.inject("a", InjectOp::Probe { value: v }).expect("known");
        }
        let start = w.log.len();
        assert!(w.run_until_quiet(QUIET_BUDGET));
        let seqs: Vec<u64> = w.log[start..]
            .iter()
            .filter_map(|(_, n, i)| match i {
                Input::Bytes { data, .. } if n == "b" => {
                    let mut d = ircu3_node::frame::FrameDecoder::new();
                    d.push(data);
                    match d.next_frame() {
                        Ok(Some(ircu3_node::frame::Frame::Event(ev))) => Some(ev.seq),
                        _ => None,
                    }
                }
                _ => None,
            })
            .collect();
        assert_eq!(seqs, (1..=20).collect::<Vec<_>>(), "seed {seed}");
    }
}

#[test]
fn timers_fire_in_order() {
    let mut w = pair(0);
    let base = w.now().mono_ns;
    for output in [
        Output::SetTimer {
            timer: TimerId::AckTimeout { seq: 1 },
            at_mono_ns: base + 30 * MS,
        },
        Output::SetTimer {
            timer: TimerId::AckTimeout { seq: 2 },
            at_mono_ns: base + 10 * MS,
        },
        Output::SetTimer {
            timer: TimerId::AckTimeout { seq: 3 },
            at_mono_ns: base + 20 * MS,
        },
        // Replaces seq 2's earlier deadline.
        Output::SetTimer {
            timer: TimerId::AckTimeout { seq: 2 },
            at_mono_ns: base + 40 * MS,
        },
    ] {
        w.process_node_output("a", output);
    }
    w.run_for_ms(100);
    let fired: Vec<(u64, u64)> = w
        .log
        .iter()
        .filter_map(|(at, n, i)| match i {
            Input::TimerFired {
                timer: TimerId::AckTimeout { seq },
            } if n == "a" => Some((*seq, *at)),
            _ => None,
        })
        .collect();
    assert_eq!(
        fired,
        vec![
            (3, base + 20 * MS),
            (1, base + 30 * MS),
            (2, base + 40 * MS)
        ]
    );
}

#[test]
fn beacon_timer_from_node_new_fires() {
    let mut w = pair(0);
    w.run_for_ms(600);
    assert!(w.log.iter().any(|(at, n, i)| n == "a"
        && *at == 500 * MS
        && matches!(
            i,
            Input::TimerFired {
                timer: TimerId::Beacon
            }
        )));
}

#[test]
fn run_until_quiet_terminates() {
    let mut w = mesh3(11);
    for v in 0..10 {
        w.inject("a", InjectOp::Probe { value: v }).expect("known");
    }
    assert!(w.in_flight() > 0);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    assert_eq!(w.in_flight(), 0);
    assert!(w.now().mono_ns < QUIET_BUDGET);
    // Already quiet: returns at once.
    let t = w.now();
    assert!(w.run_until_quiet(QUIET_BUDGET));
    assert_eq!(w.now(), t);
}

#[test]
fn run_until_quiet_respects_budget() {
    let mut w = pair(0);
    assert!(w.in_flight() > 0, "hellos on the wire");
    assert!(!w.run_until_quiet(0));
    assert_eq!(w.now().mono_ns, 0);
}

#[test]
fn run_until_advances_clock_without_events() {
    let mut w = pair(0);
    w.run_until(5_000 * MS);
    assert_eq!(w.now().mono_ns, 5_000 * MS);
    assert_eq!(w.now().wall_ms, World::START_WALL_MS + 5_000);
    assert!(w.step(), "beacon timer keeps re-arming");
}

#[test]
fn skew_applies_to_wall_clock_only() {
    let mut w = pair(0);
    w.run_for_ms(1_000);
    w.set_skew("a", 300);
    let ta = w.node_time("a").expect("known");
    let tb = w.node_time("b").expect("known");
    assert_eq!(ta.wall_ms, World::START_WALL_MS + 1_000 + 300);
    assert_eq!(tb.wall_ms, World::START_WALL_MS + 1_000);
    assert_eq!(ta.mono_ns, tb.mono_ns);
    assert_eq!(ta.mono_ns, w.now().mono_ns);
    w.jump_clock("a", -500);
    assert_eq!(
        w.node_time("a").expect("known").wall_ms,
        World::START_WALL_MS + 1_000 - 200
    );
    // The node sees the skewed wall clock: its event stamp carries it.
    w.set_skew("b", 250);
    w.inject("b", InjectOp::Probe { value: 1 }).expect("known");
    let ev = w.created_events().last().expect("created");
    assert_eq!(ev.stamp.wall_ms, World::START_WALL_MS + 1_000 + 250);
    assert_eq!(w.now().wall_ms, World::START_WALL_MS + 1_000);
}

#[test]
fn inject_on_unknown_node_errors() {
    let mut w = pair(0);
    assert_eq!(
        w.inject("nope", InjectOp::Probe { value: 1 }),
        Err(WorldError::UnknownNode("nope".to_string()))
    );
}

#[test]
fn request_ids_count_from_one() {
    let mut w = pair(0);
    assert_eq!(
        w.inject("a", InjectOp::Probe { value: 1 }),
        Ok(RequestId(1))
    );
    assert_eq!(
        w.inject("b", InjectOp::Probe { value: 2 }),
        Ok(RequestId(2))
    );
    assert_eq!(w.outputs_for(RequestId(99)), &[]);
    assert_eq!(w.inject_outcome(RequestId(99)), None);
}

#[test]
fn kill_drops_links_and_restart_rejoins_with_new_incarnation() {
    let mut w = mesh3(4);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let old = w.snapshot("c").expect("alive").incarnation;
    w.kill("c");
    assert!(!w.is_alive("c"));
    assert!(w.snapshot("c").is_none());
    assert_eq!(established(&w, "a").len(), 1);
    let r = w.inject("c", InjectOp::Probe { value: 1 }).expect("known");
    assert!(matches!(
        w.inject_outcome(r),
        Some(InjectOutcome::Refused { .. })
    ));
    w.run_for_ms(1_000);
    let cfg = node_specs(
        &members(&["a", "b", "c"]),
        &links(&[("a", "b"), ("a", "c"), ("b", "c")]),
    )
    .into_iter()
    .find(|s| s.name == "c")
    .expect("c")
    .config;
    let inc = w.restart("c", cfg);
    assert!(inc > old);
    assert_eq!(inc.0, w.now().wall_ms);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    assert_eq!(established(&w, "c").len(), 2);
    w.inject("c", InjectOp::Probe { value: 9 }).expect("known");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    assert!(has_probe(&w, "a", 9));
}

#[test]
fn pause_defers_deliveries_in_order() {
    let mut w = pair(2);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.pause("b");
    w.inject("a", InjectOp::Probe { value: 1 }).expect("known");
    w.inject("a", InjectOp::Probe { value: 2 }).expect("known");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    assert!(!has_probe(&w, "b", 1));
    w.resume("b");
    assert!(has_probe(&w, "b", 1));
    assert!(has_probe(&w, "b", 2));
}

#[test]
fn resume_coalesced_reads_a_links_deferred_bytes_at_once() {
    let mut w = pair(2);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.pause("b");
    w.inject("a", InjectOp::Probe { value: 1 }).expect("known");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.inject("a", InjectOp::Probe { value: 2 }).expect("known");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let bytes = |w: &World| {
        w.nodes["b"]
            .pending
            .iter()
            .filter(|i| matches!(i, ServerInput::Node(Input::Bytes { .. })))
            .count()
    };
    assert!(bytes(&w) >= 2, "one input per send while paused");
    // Nothing but the one link's bytes is deferred here (timers aside), so they are read in one input.
    let others = w.nodes["b"].pending.len() - bytes(&w);
    let before = w.log.len();
    w.resume_coalesced("b");
    assert!(has_probe(&w, "b", 1));
    assert!(has_probe(&w, "b", 2));
    let reads = w.log[before..]
        .iter()
        .filter(|(_, n, i)| n == "b" && matches!(i, Input::Bytes { .. }))
        .count();
    assert_eq!(reads, 1, "{others} other inputs deferred");
}

#[test]
fn partition_blocks_cross_group_links_and_heal_restores() {
    let mut w = mesh3(8);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.partition(&[vec!["a".to_string()]]);
    assert!(established(&w, "a").is_empty());
    assert_eq!(established(&w, "b").len(), 1, "b-c stays up");
    w.inject("a", InjectOp::Probe { value: 1 }).expect("known");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    assert!(!has_probe(&w, "b", 1));
    w.heal();
    assert!(w.run_until_quiet(QUIET_BUDGET));
    assert_eq!(established(&w, "a").len(), 2);
}

#[test]
fn one_way_drop_loses_only_that_direction_and_heal_restores_it() {
    let mut w = pair(9);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.drop_one_way("a", "b");
    assert!(w.one_way_dropped("a", "b"));
    assert!(!w.one_way_dropped("b", "a"));
    w.inject("a", InjectOp::Probe { value: 1 }).expect("known");
    w.inject("b", InjectOp::Probe { value: 2 }).expect("known");
    w.run_for_ms(300);
    assert!(!has_probe(&w, "b", 1), "a -> b is dropped");
    assert!(has_probe(&w, "a", 2), "b -> a still flows");
    w.heal();
    assert!(!w.one_way_dropped("a", "b"));
    w.inject("a", InjectOp::Probe { value: 3 }).expect("known");
    w.run_for_ms(10_000);
    assert!(has_probe(&w, "b", 3), "a -> b flows again after the heal");
}

#[test]
fn restore_one_way_undoes_a_drop_and_drops_are_per_direction() {
    let mut w = pair(10);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.drop_one_way("b", "a");
    w.inject("b", InjectOp::Probe { value: 1 }).expect("known");
    w.run_for_ms(300);
    assert!(!has_probe(&w, "a", 1));
    w.restore_one_way("b", "a");
    assert!(!w.one_way_dropped("b", "a"));
    w.inject("b", InjectOp::Probe { value: 2 }).expect("known");
    w.run_for_ms(300);
    assert!(has_probe(&w, "a", 2));
}

#[test]
fn next_scheduled_ns_is_the_queue_head() {
    let mut w = pair(11);
    let head = w.queue.first_key_value().map(|(&(at, _), _)| at);
    assert_eq!(w.next_scheduled_ns(), head);
    assert!(head.is_some(), "timers are armed");
    w.step();
    assert!(w.next_scheduled_ns() >= Some(w.now().mono_ns));
}

#[test]
fn set_delay_adds_latency() {
    let mut w = pair(1);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.set_delay("a", 1_000);
    // Measured on one probe in the delayed direction: with periodic beacons every 500 ms and a
    // 1 s egress delay, `a` always has bytes in flight, so the world never goes quiet.
    w.inject("a", InjectOp::Probe { value: 7 }).expect("known");
    let start = w.now().mono_ns;
    while !has_probe(&w, "b", 7) && w.now().mono_ns - start <= 2_000 * MS {
        assert!(w.step(), "beacon timers keep the queue non-empty");
    }
    let latency = w.now().mono_ns - start;
    assert!(has_probe(&w, "b", 7), "probe not delivered within 2 s");
    assert!(latency >= 1_001 * MS, "latency {latency} ns");
    assert!(latency <= 1_050 * MS, "latency {latency} ns");
}

#[test]
fn set_delay_applies_to_the_senders_egress_only() {
    let mut w = pair(1);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.set_delay("a", 1_000);
    // Bytes into the delayed node are not slowed (like netem egress on its interface).
    w.inject("b", InjectOp::Probe { value: 2 }).expect("known");
    w.run_for_ms(100);
    assert!(has_probe(&w, "a", 2));
    // Bytes out of it are.
    w.inject("a", InjectOp::Probe { value: 3 }).expect("known");
    w.run_for_ms(500);
    assert!(!has_probe(&w, "b", 3));
    w.run_for_ms(1_000);
    assert!(has_probe(&w, "b", 3));
}

#[test]
fn link_lag_shapes_one_direction() {
    let mut w = pair(1);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.impair(
        "a",
        "b",
        net::Impairment {
            delay_ms: 700,
            jitter_ms: 100,
            loss_pct: 0,
            ..net::Impairment::default()
        },
    );
    w.inject("b", InjectOp::Probe { value: 4 }).expect("known");
    w.run_for_ms(100);
    assert!(has_probe(&w, "a", 4), "b -> a is not shaped");
    w.inject("a", InjectOp::Probe { value: 5 }).expect("known");
    w.run_for_ms(690);
    assert!(!has_probe(&w, "b", 5));
    w.run_for_ms(170);
    assert!(has_probe(&w, "b", 5));
    w.impair("a", "b", net::Impairment::default());
    w.inject("a", InjectOp::Probe { value: 6 }).expect("known");
    w.run_for_ms(1_000);
    assert!(has_probe(&w, "b", 6));
}

#[test]
fn record_sends_keeps_each_directions_sends_and_arrivals() {
    let mut w = pair(1);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.impair(
        "a",
        "b",
        net::Impairment {
            delay_ms: 700,
            ..net::Impairment::default()
        },
    );
    // Nothing is recorded before `record_sends`.
    w.inject("a", InjectOp::Probe { value: 1 }).expect("known");
    w.run_for_ms(1_000);
    assert!(w.sends("a", "b").is_empty());
    w.record_sends();
    let start = w.now().mono_ns;
    w.inject("a", InjectOp::Probe { value: 2 }).expect("known");
    w.inject("b", InjectOp::Probe { value: 3 }).expect("known");
    w.run_for_ms(1_000);
    let slow = w.sends("a", "b");
    assert!(!slow.is_empty());
    for &(sent, arrived) in slow {
        assert!(sent >= start, "{slow:?}");
        assert!(arrived >= sent + 700 * MS, "{slow:?}");
    }
    assert!(slow.windows(2).all(|p| p[0].1 <= p[1].1), "{slow:?}");
    // The unimpaired direction is fast.
    let fast = w.sends("b", "a");
    assert!(!fast.is_empty());
    for &(sent, arrived) in fast {
        assert!(arrived < sent + 100 * MS, "{fast:?}");
    }
}

#[test]
fn blackhole_holds_bytes_until_released() {
    let mut w = pair(1);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.blackhole("a", "b");
    w.inject("a", InjectOp::Probe { value: 8 }).expect("known");
    // Shorter than the receiver's link idle timeout (twice the reachability timeout), so the connection survives.
    w.run_for_ms(1_500);
    assert!(!has_probe(&w, "b", 8));
    assert!(w.blackhole_bytes("a", "b") > 0);
    w.release_blackhole("a", "b");
    assert_eq!(w.blackhole_bytes("a", "b"), 0);
    w.run_for_ms(100);
    assert!(has_probe(&w, "b", 8), "held bytes arrive after the release");
    // Longer: the receiver closes the idle link, and what was held for it is lost with the connection.
    w.blackhole("a", "b");
    w.inject("a", InjectOp::Probe { value: 9 }).expect("known");
    w.run_for_ms(10_000);
    w.release_blackhole("a", "b");
    w.run_for_ms(1_000);
    assert!(!has_probe(&w, "b", 9));
}

/// The next frame of a link's received stream (decoder from `FrameDecoder::default`): the peer's preamble comes first
/// and settles the version, as in the node.
fn next_link_frame(d: &mut ircu3_node::frame::FrameDecoder) -> Option<ircu3_node::frame::Frame> {
    use ircu3_node::frame::ProtocolRange;
    if d.version().is_none() {
        let p = d.next_preamble().expect("well-formed preamble")?;
        d.set_version(
            ProtocolRange::BUILD
                .negotiate(p.protocols)
                .expect("a common version"),
        );
    }
    d.next_frame().expect("well-formed stream")
}

fn mesh3_specs() -> (Vec<SimNodeSpec>, Vec<(String, String)>) {
    let l = links(&[("a", "b"), ("a", "c"), ("b", "c")]);
    (node_specs(&members(&["a", "b", "c"]), &l), l)
}

/// Decodes every link's received byte stream from the delivery log; returns the number of
/// `Bytes` inputs and the number of frames decoded, each link's preamble counted as one.
fn decode_log(w: &World) -> (usize, usize) {
    let mut decoders: BTreeMap<LinkId, ircu3_node::frame::FrameDecoder> = BTreeMap::new();
    let (mut chunks, mut frames) = (0, 0);
    for (_, _, input) in &w.log {
        if let Input::Bytes { link, data } = input {
            chunks += 1;
            let d = decoders.entry(*link).or_default();
            let negotiated = d.version().is_some();
            d.push(data);
            while next_link_frame(d).is_some() {
                frames += 1;
            }
            if !negotiated && d.version().is_some() {
                frames += 1;
            }
        }
    }
    (chunks, frames)
}

#[test]
fn chunk_splitting_keeps_frames_decodable_and_probes_propagate() {
    let (mut total_chunks, mut total_frames) = (0, 0);
    for seed in 0..20 {
        let (specs, l) = mesh3_specs();
        let mut w = World::with_options(
            seed,
            specs,
            l,
            WorldOptions {
                split_chunks: true,
                ..WorldOptions::default()
            },
        );
        assert!(w.run_until_quiet(QUIET_BUDGET));
        for (i, n) in ["a", "b", "c", "a", "b", "c"].into_iter().enumerate() {
            w.inject(n, InjectOp::Probe { value: i as u64 })
                .expect("known");
            w.run_for_ms(3);
        }
        assert!(w.run_until_quiet(QUIET_BUDGET));
        for n in ["a", "b", "c"] {
            assert_eq!(established(&w, n).len(), 2, "seed {seed} {n}");
            for v in 0..6 {
                assert!(has_probe(&w, n, v), "seed {seed}: {n} lacks probe {v}");
            }
        }
        let (chunks, frames) = decode_log(&w);
        total_chunks += chunks;
        total_frames += frames;
    }
    assert!(
        total_chunks > total_frames,
        "splitting produced more chunks ({total_chunks}) than frames ({total_frames})"
    );
}

#[test]
fn chunk_splitting_is_off_by_default_and_seed_deterministic() {
    let run = |split: bool| {
        let (specs, l) = mesh3_specs();
        let mut w = World::with_options(
            7,
            specs,
            l,
            WorldOptions {
                split_chunks: split,
                ..WorldOptions::default()
            },
        );
        w.inject("a", InjectOp::Probe { value: 1 }).expect("known");
        assert!(w.run_until_quiet(QUIET_BUDGET));
        w.trace_hash()
    };
    let (specs, l) = mesh3_specs();
    let mut plain = World::new(7, specs, l);
    plain
        .inject("a", InjectOp::Probe { value: 1 })
        .expect("known");
    assert!(plain.run_until_quiet(QUIET_BUDGET));
    assert_eq!(
        run(false),
        plain.trace_hash(),
        "default keeps traces stable"
    );
    assert_eq!(run(true), run(true));
    assert_ne!(run(true), run(false));
    let (chunks, frames) = decode_log(&plain);
    assert_eq!(chunks, frames, "unsplit: one chunk per frame");
}

#[test]
fn close_sends_link_down_to_peer_only_then_redials_with_fresh_ids() {
    let mut w = pair(12);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let a_old = established(&w, "a");
    let b_old = established(&w, "b");
    let start = w.log.len();
    let t0 = w.now().mono_ns;
    // An oversized length prefix makes `a` close the link with a decode error.
    w.deliver(
        "a",
        ServerInput::Node(Input::Bytes {
            link: a_old[0],
            data: u32::MAX.to_be_bytes().to_vec(),
        }),
    );
    let downs: Vec<(String, LinkId)> = w.log[start..]
        .iter()
        .filter_map(|(_, n, i)| match i {
            Input::LinkDown { link } => Some((n.clone(), *link)),
            _ => None,
        })
        .collect();
    assert_eq!(downs, vec![("b".to_string(), b_old[0])], "only the peer");
    assert!(established(&w, "a").is_empty());
    let after_close = w.log.len();
    w.run_for_ms(250);
    let ups: Vec<(u64, String, LinkId)> = w.log[after_close..]
        .iter()
        .filter_map(|(at, n, i)| match i {
            Input::LinkUp { link, .. } => Some((*at, n.clone(), *link)),
            _ => None,
        })
        .collect();
    assert_eq!(ups.len(), 2, "LinkUp to both sides: {ups:?}");
    for (at, n, link) in &ups {
        assert_eq!(*at, t0 + net::REDIAL_DELAY_NS, "{n}");
        assert!(!a_old.contains(link) && !b_old.contains(link), "fresh id");
    }
    assert_eq!(ups[0].1, "a");
    assert_eq!(ups[1].1, "b");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    assert_eq!(established(&w, "a").len(), 1);
    assert_eq!(established(&w, "b").len(), 1);
}

#[test]
fn kill_cancels_armed_timers_and_clears_pending() {
    let mut w = pair(3);
    w.run_for_ms(100);
    w.pause("b");
    w.inject("a", InjectOp::Probe { value: 1 }).expect("known");
    w.run_for_ms(100);
    assert!(
        !w.nodes["b"].pending.is_empty(),
        "bytes deferred while paused"
    );
    assert!(
        w.nodes["b"]
            .timers
            .contains_key(&ServerTimer::Node(TimerId::Beacon)),
        "beacon armed"
    );
    w.kill("b");
    assert!(w.nodes["b"].pending.is_empty());
    assert!(w.nodes["b"].timers.is_empty());
    assert!(
        w.queue
            .values()
            .all(|s| !matches!(s, Scheduled::Timer { node, .. } if node == "b"))
    );
    let start = w.log.len();
    w.run_for_ms(2_000);
    assert!(w.log[start..].iter().all(|(_, n, _)| n != "b"));
}

#[test]
fn partition_while_paused_queues_bytes_then_link_down() {
    let mut w = pair(4);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let b_link = established(&w, "b")[0];
    w.pause("b");
    w.inject("a", InjectOp::Probe { value: 42 }).expect("known");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.partition(&[vec!["a".to_string()]]);
    // Sweeps fired while paused are deferred too; only the node inputs matter here.
    let pending: Vec<Input> = w.nodes["b"]
        .pending
        .iter()
        .filter_map(|i| match i {
            ServerInput::Node(i) => Some(i.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(pending.len(), 2, "{pending:?}");
    assert!(matches!(&pending[0], Input::Bytes { link, .. } if *link == b_link));
    assert_eq!(pending[1], Input::LinkDown { link: b_link });
    w.resume("b");
    assert!(
        has_probe(&w, "b", 42),
        "bytes are processed before the LinkDown"
    );
    assert!(established(&w, "b").is_empty(), "still partitioned");
}

#[test]
fn trace_hash_differs_when_only_a_node_name_differs() {
    let run = |other: &str| {
        let mut w = World::from_topology(5, members(&["a", other]), links(&[("a", other)]));
        w.inject("a", InjectOp::Probe { value: 1 }).expect("known");
        assert!(w.run_until_quiet(QUIET_BUDGET));
        w.trace_hash()
    };
    assert_ne!(run("b"), run("x"));
}

#[test]
fn restart_of_skewed_node_uses_skewed_wall_for_incarnation() {
    let mut w = mesh3(4);
    w.run_for_ms(1_000);
    let (specs, _) = mesh3_specs();
    let cfg = specs.into_iter().find(|s| s.name == "c").expect("c").config;
    w.set_skew("c", 5_000);
    let inc = w.restart("c", cfg.clone());
    assert_eq!(inc.0, w.now().wall_ms + 5_000);
    assert_eq!(w.snapshot("c").expect("alive").incarnation, inc);
    // A skew far behind falls back to old + 1.
    w.set_skew("c", -100_000);
    let inc2 = w.restart("c", cfg);
    assert_eq!(inc2.0, inc.0 + 1);
}

// ---- simulated IRC clients ----

/// Opens a client on `node`, registers it as `nick` and runs until quiet.
fn register(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = w.client_open(node);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n").as_bytes(),
    );
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.run_for_ms(500);
    conn
}

/// Runs until every node is ready.
fn until_ready(w: &mut World) {
    for _ in 0..600 {
        let names = w.node_names();
        if names.iter().all(|n| w.node(n).is_some_and(|n| n.ready())) {
            return;
        }
        w.run_for_ms(100);
    }
    panic!("never ready");
}

fn numerics(lines: &[String], code: &str) -> usize {
    lines
        .iter()
        .filter(|l| l.split(' ').nth(1) == Some(code))
        .count()
}

#[test]
fn clients_register_and_see_each_other_across_nodes() {
    let mut w = mesh3(11);
    until_ready(&mut w);
    let a = register(&mut w, "a", "alice");
    let c = register(&mut w, "c", "carol");
    let la = w.client_take_lines(a);
    assert!(la[0].starts_with(":a.simnet 001 alice "), "{la:?}");
    assert!(la.iter().all(|l| !l.ends_with('\r')));
    assert_eq!(numerics(&w.client_take_lines(c), "001"), 1);
    assert!(w.client_take_lines(a).is_empty(), "lines are drained");

    w.client_send(a, b"JOIN #x\r\n");
    w.run_for_ms(500);
    w.client_send(c, b"JOIN #x\r\n");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.run_for_ms(500);
    w.client_send(c, b"PRIVMSG #x :hi there\r\n");
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.run_for_ms(500);
    let la = w.client_take_lines(a);
    assert!(
        la.iter()
            .any(|l| l.starts_with(":carol!") && l.contains(" JOIN #x")),
        "{la:?}"
    );
    assert!(
        la.iter()
            .any(|l| l.starts_with(":carol!") && l.ends_with("PRIVMSG #x :hi there")),
        "{la:?}"
    );
    assert_eq!(w.server("b").expect("alive").state().users.len(), 2);
    assert_eq!(w.client_node(a), Some("a"));

    w.client_close(c);
    assert_eq!(w.client_closed(c), Some("closed by client"));
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w.run_for_ms(500);
    let la = w.client_take_lines(a);
    assert!(
        la.iter()
            .any(|l| l.starts_with(":carol!") && l.contains(" QUIT ")),
        "{la:?}"
    );
    assert_eq!(w.node("a").expect("alive").state().users.len(), 1);
}

/// Opens a client on `a` and logs in as alice with SASL PLAIN; the lines it got.
fn sasl_login(w: &mut World, password: &str) -> Vec<String> {
    let conn = w.client_open("a");
    let b64 = base64_encode(format!("\0alice\0{password}").as_bytes());
    let script = format!(
        "CAP LS 302\r\nNICK alice\r\nUSER a 0 * :a\r\nCAP REQ :sasl\r\n\
         AUTHENTICATE PLAIN\r\nAUTHENTICATE {b64}\r\n"
    );
    w.client_send(conn, script.as_bytes());
    w.run_for_ms(100);
    w.client_take_lines(conn)
}

#[test]
fn sasl_plain_uses_the_world_accounts() {
    let mut w = pair(12);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let good = sasl_login(&mut w, "alice-secret");
    assert_eq!(numerics(&good, "903"), 1, "{good:?}");
    let bad = sasl_login(&mut w, "wrong");
    assert_eq!(numerics(&bad, "904"), 1, "{bad:?}");

    let mut options = WorldOptions::default();
    options.accounts.clear();
    let (specs, l) = mesh3_specs();
    let mut w = World::with_options(12, specs, l, options);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let none = sasl_login(&mut w, "alice-secret");
    assert_eq!(numerics(&none, "904"), 1, "{none:?}");
}

/// Standard base64 with padding (enough for the SASL test).
fn base64_encode(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn killing_a_node_closes_its_clients_and_open_on_a_dead_node_is_closed() {
    let mut w = pair(13);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let a = register(&mut w, "a", "alice");
    assert_eq!(w.client_closed(a), None);
    w.kill("a");
    assert_eq!(w.client_closed(a), Some("node is down"));
    let late = w.client_open("a");
    assert_eq!(w.client_closed(late), Some("node is down"));
    w.client_send(late, b"NICK x\r\n");
    assert!(w.client_take_lines(late).is_empty());
}

#[test]
fn server_close_is_recorded_and_reported_back() {
    let mut w = pair(14);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    let a = register(&mut w, "a", "alice");
    w.client_send(a, b"QUIT :bye\r\n");
    w.run_for_ms(10);
    // IRCu sends nothing to a client on its own QUIT (`s_misc.c` 421-422); the server just closes it.
    let lines = w.client_take_lines(a);
    assert!(!lines.iter().any(|l| l.starts_with("ERROR ")), "{lines:?}");
    assert!(w.client_closed(a).is_some());
    assert!(w.server("a").expect("alive").clients().is_empty());
}

#[test]
fn sweeps_run_and_client_inputs_feed_the_trace() {
    let run = |nick: &str| {
        let mut w = pair(15);
        assert!(w.run_until_quiet(QUIET_BUDGET));
        register(&mut w, "a", nick);
        w.run_for_ms(1_000);
        assert!(
            w.nodes["a"].timers.contains_key(&ServerTimer::Sweep),
            "sweep armed"
        );
        w.trace_hash()
    };
    assert_eq!(run("alice"), run("alice"));
    assert_ne!(run("alice"), run("alicf"));
}

// ---- fake resolver, identd and WEBIRC ----

/// A booted pair (a, b) with `options`.
fn pair_with(seed: u64, options: WorldOptions) -> World {
    let (members, links) = (members(&["a", "b"]), links(&[("a", "b")]));
    let specs = node_specs(&members, &links);
    let mut w = World::with_options(seed, specs, links, options);
    assert!(w.run_until_quiet(QUIET_BUDGET));
    w
}

/// `(ident, host)` of the user holding `nick` on `a`.
fn identity(w: &World, nick: &str) -> (String, String) {
    let state = w.server("a").expect("alive").state();
    let u = state
        .users
        .values()
        .find(|u| u.nick == nick)
        .expect("registered");
    (u.ident.clone(), u.host.clone())
}

#[test]
fn fake_resolver_answers_dns_and_ident_deterministically() {
    let run = |seed: u64| {
        let mut w = pair_with(seed, WorldOptions::default());
        // The address of the next client connection, to script the answers for it.
        let probe = w.client_open("a");
        let peer: IpAddr = sim_client_ip(ConnId(probe.0 + 1)).parse().expect("ip");
        let mut lookup = SimLookup {
            delay_ms: 200,
            ..SimLookup::default()
        };
        lookup
            .dns
            .insert(peer, Some(("alice.example.net".into(), vec![peer])));
        lookup.ident.insert(peer, Some("alice".into()));
        let mut w = pair_with(
            seed,
            WorldOptions {
                lookup: Some(lookup),
                ..WorldOptions::default()
            },
        );
        let _ = w.client_open("a");
        let conn = w.client_open("a");
        assert_eq!(sim_client_ip(conn), peer.to_string());
        w.client_send(conn, b"NICK alice\r\nUSER whoever 0 * :a\r\n");
        w.run_for_ms(100);
        assert_eq!(
            w.client_take_lines(conn),
            vec![
                "NOTICE AUTH :*** Looking up your hostname",
                "NOTICE AUTH :*** Checking Ident"
            ],
            "registration waits for the answers"
        );
        w.run_for_ms(500);
        let lines = w.client_take_lines(conn);
        assert_eq!(lines[0], "NOTICE AUTH :*** Found your hostname");
        assert_eq!(lines[1], "NOTICE AUTH :*** Got ident response");
        assert_eq!(numerics(&lines, "001"), 1, "{lines:?}");
        assert_eq!(
            identity(&w, "alice"),
            ("alice".into(), "alice.example.net".into())
        );
        w.trace_hash()
    };
    assert_eq!(run(5), run(5));
}

#[test]
fn handover_mid_lookup_keeps_the_lookup() {
    let run = |handover: bool| {
        let mut w = pair_with(7, WorldOptions::default());
        let probe = w.client_open("a");
        let peer: IpAddr = sim_client_ip(ConnId(probe.0 + 1)).parse().expect("ip");
        let mut lookup = SimLookup {
            delay_ms: 300,
            ..SimLookup::default()
        };
        lookup
            .dns
            .insert(peer, Some(("dave.example.net".into(), vec![peer])));
        lookup.ident.insert(peer, Some("dave".into()));
        let mut w = pair_with(
            7,
            WorldOptions {
                lookup: Some(lookup),
                ..WorldOptions::default()
            },
        );
        let _ = w.client_open("a");
        let conn = w.client_open("a");
        w.client_send(conn, b"NICK dave\r\nUSER whoever 0 * :d\r\n");
        w.run_for_ms(100);
        if handover {
            w.handover("a").expect("handover");
        }
        w.run_for_ms(500);
        let lines = w.client_take_lines(conn);
        assert_eq!(numerics(&lines, "001"), 1, "{lines:?}");
        assert_eq!(
            identity(&w, "dave"),
            ("dave".into(), "dave.example.net".into())
        );
        w.trace_hash()
    };
    assert_eq!(run(false), run(true));
}

#[test]
fn fake_resolver_silence_times_out_after_nine_seconds() {
    let mut w = pair_with(
        3,
        WorldOptions {
            lookup: Some(SimLookup::default()),
            ..WorldOptions::default()
        },
    );
    let conn = w.client_open("a");
    w.client_send(conn, b"NICK bob\r\nUSER bob 0 * :b\r\n");
    w.run_for_ms(8_000);
    assert_eq!(w.client_take_lines(conn).len(), 2, "only the two notices");
    w.run_for_ms(2_000);
    let lines = w.client_take_lines(conn);
    assert_eq!(lines[0], "NOTICE AUTH :*** No ident response");
    assert_eq!(lines[1], "NOTICE AUTH :*** Couldn't look up your hostname");
    assert_eq!(numerics(&lines, "001"), 1, "{lines:?}");
    assert_eq!(identity(&w, "bob"), ("~bob".into(), sim_client_ip(conn)));
}

#[test]
fn fake_resolver_over_the_cap_registers_at_once_and_survives_a_handover() {
    let run = |handover: bool| {
        let mut w = pair_with(
            8,
            WorldOptions {
                lookup: Some(SimLookup {
                    max_inflight: Some(1),
                    ..SimLookup::default()
                }),
                ..WorldOptions::default()
            },
        );
        let slow = w.client_open("a");
        w.client_send(slow, b"NICK slow\r\nUSER slow 0 * :s\r\n");
        w.run_for_ms(100);
        if handover {
            w.handover("a").expect("handover");
        }
        let fast = w.client_open("a");
        w.client_send(fast, b"NICK fast\r\nUSER fast 0 * :f\r\n");
        w.run_for_ms(100);
        let lines = w.client_take_lines(fast);
        assert_eq!(
            &lines[..4],
            &[
                "NOTICE AUTH :*** Looking up your hostname",
                "NOTICE AUTH :*** Checking Ident",
                "NOTICE AUTH :*** No ident response",
                "NOTICE AUTH :*** Couldn't look up your hostname",
            ]
        );
        assert_eq!(numerics(&lines, "001"), 1, "{lines:?}");
        assert_eq!(identity(&w, "fast"), ("~fast".into(), sim_client_ip(fast)));
        assert_eq!(w.client_take_lines(slow).len(), 2, "still waiting");
        w.trace_hash()
    };
    assert_eq!(run(false), run(true));
}

#[test]
fn webirc_blocks_authorize_by_gateway_address_and_password() {
    let mut w = pair_with(
        4,
        WorldOptions {
            webirc: vec![SimWebirc {
                hosts: vec!["10.0.0.0/8".into()],
                password: "gw-secret".into(),
                description: Some("gateway".into()),
            }],
            ..WorldOptions::default()
        },
    );
    let conn = w.client_open("a");
    w.client_send(
        conn,
        b"WEBIRC gw-secret kiwi user.example.org 203.0.113.9\r\nNICK carol\r\nUSER carol 0 * :c\r\n",
    );
    w.run_for_ms(100);
    let lines = w.client_take_lines(conn);
    assert_eq!(numerics(&lines, "001"), 1, "{lines:?}");
    assert_eq!(
        identity(&w, "carol"),
        ("carol".into(), "user.example.org".into())
    );
    let bad = w.client_open("a");
    w.client_send(bad, b"WEBIRC wrong kiwi user.example.org 203.0.113.9\r\n");
    w.run_for_ms(100);
    assert_eq!(w.client_closed(bad), Some("WEBIRC not authorized"));
}
