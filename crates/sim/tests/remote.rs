//! Node plumbing in the simulator (no irc commands
//! yet): remote query and reply frames across a 3-hop line, a query lost to a partition (it is not stored, so the
//! heal does not bring it back) ending in the querier's timeout, and `LinkDrop`/`LinkDial` (SQUIT/CONNECT) on a ring:
//! the dropped link stays down for its hold while the peer stays a member reachable the other way round, and a dial
//! brings it back at once. Each scenario runs over several seeds.

use ircu3_core::ids::{OriginId, ServerId};
use ircu3_node::config::NodeConfig;
use ircu3_node::io::{Input, Output, QUERY_EXPIRY_MS, RequestId};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, network_config, seed_range_capped};

const NODES: [&str; 4] = ["a", "b", "c", "d"];
/// Request ids of the test (the world numbers its own injects from 1).
const Q: u64 = 1 << 41;

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(x, y)| (x.to_string(), y.to_string()))
        .collect()
}

/// a - b - c - d: d is three hops from a.
fn line() -> Vec<(String, String)> {
    pairs(&[("a", "b"), ("b", "c"), ("c", "d")])
}

/// a - b - c - d - a.
fn ring() -> Vec<(String, String)> {
    pairs(&[("a", "b"), ("b", "c"), ("c", "d"), ("d", "a")])
}

fn id(name: &str) -> ServerId {
    let i = NODES.iter().position(|n| *n == name).expect("a node");
    ServerId(u32::try_from(i).expect("small") + 1)
}

/// The world over `links`, booted.
fn world(seed: u64, links: Vec<(String, String)>) -> World {
    let members: Vec<(String, ServerId)> = NODES.iter().map(|n| (n.to_string(), id(n))).collect();
    let network = network_config(&members, &links);
    let specs = NODES
        .iter()
        .map(|n| {
            let c = NodeConfig::with_defaults(n, id(n), network.clone());
            SimNodeSpec {
                name: n.to_string(),
                config: c,
            }
        })
        .collect();
    let mut w = World::new(seed, specs, links);
    w.run_for_ms(BOOT_MS + 4_000);
    w
}

fn origin_of(w: &World, node: &str) -> OriginId {
    w.node(node).expect("alive").origin()
}

fn query(id: u64, to: &str, payload: &[u8]) -> Input {
    Input::Query {
        id: RequestId(id),
        to: self::id(to),
        payload: payload.to_vec(),
    }
}

fn refusal(w: &World, request: u64) -> Option<String> {
    w.outputs_for(RequestId(request))
        .iter()
        .find_map(|o| match o {
            Output::Refused { reason, .. } => Some(reason.clone()),
            _ => None,
        })
}

fn linked(w: &World, node: &str) -> Vec<ServerId> {
    w.node(node)
        .expect("alive")
        .linked_peers()
        .into_iter()
        .collect()
}

#[test]
fn a_query_crosses_a_three_hop_line_and_its_answer_comes_back() {
    for seed in seed_range_capped(10) {
        let mut w = world(seed, line());
        let a = origin_of(&w, "a");
        w.input("a", query(Q, "d", b"WHOIS dave")).expect("a");
        w.run_for_ms(500);
        assert_eq!(refusal(&w, Q), None, "seed {seed}");
        assert_eq!(
            w.query_outputs("d"),
            [Output::Query {
                from: a,
                id: RequestId(Q),
                payload: b"WHOIS dave".to_vec(),
            }],
            "seed {seed}"
        );
        for n in ["a", "b", "c"] {
            assert!(w.query_outputs(n).is_empty(), "seed {seed}: {n}");
        }
        w.input(
            "d",
            Input::QueryReply {
                to: a,
                id: RequestId(Q),
                payload: b"311 dave".to_vec(),
            },
        )
        .expect("d");
        w.run_for_ms(500);
        assert_eq!(
            w.query_outputs("a"),
            [Output::QueryReply {
                from: origin_of(&w, "d"),
                id: RequestId(Q),
                payload: b"311 dave".to_vec(),
            }],
            "seed {seed}"
        );
        // Answered: no timeout follows.
        w.run_for_ms(QUERY_EXPIRY_MS + 2_000);
        assert_eq!(w.query_outputs("a").len(), 1, "seed {seed}");
        for n in NODES {
            let c = w.snapshot(n).expect("alive").counters;
            assert_eq!(
                (c.query_duplicates, c.query_ttl_dropped),
                (0, 0),
                "seed {seed}: {n} (a line has one path)"
            );
        }
    }
}

/// The query is in flight when the line splits between b and c: it never reaches d, not even after the heal (it is
/// not stored), and a times out after `QUERY_EXPIRY_MS`. While split, a new query to d is refused as unreachable.
#[test]
fn a_query_lost_to_a_partition_times_out() {
    for seed in seed_range_capped(10) {
        let mut w = world(seed, line());
        w.input("a", query(Q, "d", b"x")).expect("a");
        w.partition(&[vec!["a".into(), "b".into()], vec!["c".into(), "d".into()]]);
        w.run_for_ms(QUERY_EXPIRY_MS - 1_000);
        assert!(w.query_outputs("a").is_empty(), "seed {seed}");
        w.run_for_ms(2_000);
        assert_eq!(
            w.query_outputs("a"),
            [Output::QueryTimeout { id: RequestId(Q) }],
            "seed {seed}"
        );
        assert!(w.query_outputs("d").is_empty(), "seed {seed}");
        w.input("a", query(Q + 1, "d", b"y")).expect("a");
        w.run_for_ms(10);
        assert_eq!(
            refusal(&w, Q + 1).as_deref(),
            Some("unreachable"),
            "seed {seed}"
        );
        w.heal();
        w.run_for_ms(5_000);
        assert!(w.query_outputs("d").is_empty(), "seed {seed}: not replayed");
        // After the heal a query goes through again.
        w.input("a", query(Q + 2, "d", b"z")).expect("a");
        w.run_for_ms(500);
        assert_eq!(refusal(&w, Q + 2), None, "seed {seed}");
        assert_eq!(w.query_outputs("d").len(), 1, "seed {seed}");
    }
}

/// SQUIT on a ring: b drops its link to c with a 4 s hold. The link stays down for the hold (the sim keeps redialling
/// it; b closes each attempt), c stays a member and reachable through a and d (a query from b to c still gets
/// through), and the link is back after the hold. A second drop with a long hold is ended by a dial (CONNECT): b
/// dials c (the lower id dials), so the link is back at once.
#[test]
fn squit_holds_a_link_down_and_connect_brings_it_back() {
    for seed in seed_range_capped(10) {
        let mut w = world(seed, ring());
        let (b, c) = (id("b"), id("c"));
        assert!(linked(&w, "b").contains(&c), "seed {seed}");
        w.input(
            "b",
            Input::LinkDrop {
                request: RequestId(Q),
                peer: c,
                hold_ms: 4_000,
            },
        )
        .expect("b");
        w.run_for_ms(3_000);
        assert_eq!(refusal(&w, Q), None, "seed {seed}");
        assert!(!linked(&w, "b").contains(&c), "seed {seed}");
        assert!(!linked(&w, "c").contains(&b), "seed {seed}");
        assert!(
            w.snapshot("b").expect("alive").counters.links_held_down > 0,
            "seed {seed}: redials were refused"
        );
        let snap = w.snapshot("b").expect("alive");
        assert!(
            snap.reachable.contains(&c),
            "seed {seed}: reachable the other way"
        );
        assert!(snap.state.excluded.is_empty(), "seed {seed}");
        w.input("b", query(Q + 1, "c", b"q")).expect("b");
        w.run_for_ms(500);
        assert_eq!(
            w.query_outputs("c").len(),
            1,
            "seed {seed}: the long way round"
        );
        w.run_for_ms(3_000);
        assert!(
            linked(&w, "b").contains(&c),
            "seed {seed}: back after the hold"
        );

        w.input(
            "b",
            Input::LinkDrop {
                request: RequestId(Q + 2),
                peer: c,
                hold_ms: 600_000,
            },
        )
        .expect("b");
        w.run_for_ms(2_000);
        assert!(!linked(&w, "b").contains(&c), "seed {seed}");
        w.input(
            "b",
            Input::LinkDial {
                request: RequestId(Q + 3),
                peer: c,
            },
        )
        .expect("b");
        w.run_for_ms(200);
        assert_eq!(refusal(&w, Q + 3), None, "seed {seed}");
        assert!(linked(&w, "b").contains(&c), "seed {seed}: dialled at once");
        // Only configured links: b and d are no link neighbours on the ring.
        w.input(
            "b",
            Input::LinkDrop {
                request: RequestId(Q + 4),
                peer: id("d"),
                hold_ms: 1_000,
            },
        )
        .expect("b");
        w.run_for_ms(10);
        assert_eq!(
            refusal(&w, Q + 4).as_deref(),
            Some("not a configured link"),
            "seed {seed}"
        );
    }
}
