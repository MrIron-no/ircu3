//! Remote queries in the node: routing across a line, dedupe, TTL, expiry, partitions, refusals and the
//! frame checks.

use super::*;
use crate::frame::{QueryFrame, QueryReplyFrame};
use crate::io::{MAX_PENDING_QUERIES, MAX_QUERY_PAYLOAD_BYTES, QUERY_EXPIRY_MS};

/// `n` hubs wired by `edges`, ticked to 3 s.
fn wired(n: u32, edges: &[(usize, usize)]) -> Mesh {
    let mut m = Mesh::new_with(n, edges, |_| {});
    m.run();
    let mut ms = 500;
    while ms <= 3_000 {
        m.tick_all(ms);
        ms += 500;
    }
    m
}

/// hub1 - hub2 - hub3 - hub4: hub4 is three hops from hub1.
fn line() -> Mesh {
    wired(4, &[(0, 1), (1, 2), (2, 3)])
}

/// Delivers `input` to node `at` now and runs the mesh; the node's outputs.
fn input_at(m: &mut Mesh, at: usize, input: Input) -> Vec<Output> {
    let out = m.nodes[at].handle(t(m.now_ms), input);
    m.absorb(at, out.clone());
    m.run();
    out
}

fn query(id: u64, to: u32, payload: &[u8]) -> Input {
    Input::Query {
        id: RequestId(id),
        to: ServerId(to),
        payload: payload.to_vec(),
    }
}

fn refused(out: &[Output]) -> Option<String> {
    out.iter().find_map(|o| match o {
        Output::Refused { reason, .. } => Some(reason.clone()),
        _ => None,
    })
}

/// Ticks every node each 500 ms from the mesh's time up to `until_ms`.
fn tick_until(m: &mut Mesh, until_ms: u64) {
    let mut ms = m.now_ms;
    while ms < until_ms {
        ms = (ms + 500).min(until_ms);
        m.tick_all(ms);
    }
}

fn query_frames_in(m: &Mesh, i: usize) -> u32 {
    m.kinds_in[i].get(&10).copied().unwrap_or(0)
}

/// The query crosses the three hops to hub4, which alone hands it up; its answer comes back to hub1. Each node sees
/// each frame once (a line has no second path).
#[test]
fn a_query_crosses_a_three_hop_line_and_is_answered() {
    let mut m = line();
    let out = input_at(&mut m, 0, query(7, 4, b"WHOIS alice"));
    assert_eq!(refused(&out), None);
    assert_eq!(
        m.queries[3],
        vec![Output::Query {
            from: origin(1),
            id: RequestId(7),
            payload: b"WHOIS alice".to_vec(),
        }]
    );
    for (i, got) in m.queries.iter().enumerate().take(3) {
        assert!(got.is_empty(), "node {i}");
    }
    assert_eq!(
        (0..4).map(|i| query_frames_in(&m, i)).collect::<Vec<_>>(),
        vec![0, 1, 1, 1]
    );
    let out = input_at(
        &mut m,
        3,
        Input::QueryReply {
            to: origin(1),
            id: RequestId(7),
            payload: b"311 alice".to_vec(),
        },
    );
    assert_eq!(
        out.iter()
            .filter(|o| matches!(o, Output::Send { .. }))
            .count(),
        1
    );
    assert_eq!(
        m.queries[0],
        vec![Output::QueryReply {
            from: origin(4),
            id: RequestId(7),
            payload: b"311 alice".to_vec(),
        }]
    );
    assert_eq!(
        (0..4)
            .map(|i| m.kinds_in[i].get(&11).copied().unwrap_or(0))
            .collect::<Vec<_>>(),
        vec![1, 1, 1, 0]
    );
    // Answered: no timeout later, and a second answer is not even sent (its key is seen).
    let out = input_at(
        &mut m,
        3,
        Input::QueryReply {
            to: origin(1),
            id: RequestId(7),
            payload: b"again".to_vec(),
        },
    );
    assert!(!out.iter().any(|o| matches!(o, Output::Send { .. })));
    assert_eq!(m.nodes[3].snapshot().counters.query_replies_dropped, 1);
    // Idle links may close while only beacons flow.
    m.allow_close = true;
    tick_until(&mut m, 3_000 + QUERY_EXPIRY_MS + 1_000);
    assert_eq!(m.queries[0].len(), 1, "{:?}", m.queries[0]);
}

/// In a triangle the query reaches hub3 directly and through hub2: handed up once, the copy counted as a duplicate.
#[test]
fn a_query_is_handed_up_once_despite_two_paths() {
    let mut m = wired(3, &[(0, 1), (1, 2), (0, 2)]);
    input_at(&mut m, 0, query(1, 3, b"q"));
    assert_eq!(m.queries[2].len(), 1);
    assert_eq!(query_frames_in(&m, 2), 2);
    assert_eq!(m.nodes[2].snapshot().counters.query_duplicates, 1);
    // hub2 forwarded it to hub3 only (not back where it came from); hub3, the target, forwards nothing.
    assert_eq!(query_frames_in(&m, 0), 0);
    assert_eq!(query_frames_in(&m, 1), 1);
    assert!(m.queries[1].is_empty());
}

#[test]
fn query_refusals() {
    let mut m = line();
    let cases = [
        (query(1, 1, b"x"), "no such server"),
        (query(2, 9, b"x"), "no such server"),
        (
            query(3, 4, &vec![0; MAX_QUERY_PAYLOAD_BYTES + 1]),
            "payload too large",
        ),
    ];
    for (input, why) in cases {
        let out = input_at(&mut m, 0, input.clone());
        assert_eq!(refused(&out).as_deref(), Some(why), "{input:?}");
    }
    // The largest payload goes.
    let out = input_at(&mut m, 0, query(4, 4, &vec![0; MAX_QUERY_PAYLOAD_BYTES]));
    assert_eq!(refused(&out), None);
    let out = input_at(&mut m, 0, query(4, 3, b"x"));
    assert_eq!(refused(&out).as_deref(), Some("duplicate query id"));
    assert_eq!(m.queries[3].len(), 1);
    assert!(m.queries[2].is_empty());
}

#[test]
fn pending_queries_are_bounded() {
    let mut m = wired(2, &[(0, 1)]);
    for id in 0..MAX_PENDING_QUERIES as u64 {
        let out = m.nodes[0].handle(t(m.now_ms), query(id, 2, b""));
        assert_eq!(refused(&out), None);
    }
    let out = m.nodes[0].handle(t(m.now_ms), query(u64::MAX, 2, b""));
    assert_eq!(refused(&out).as_deref(), Some("too many queries"));
}

#[test]
fn an_unreachable_server_is_refused() {
    let mut m = line();
    m.block(1, 2);
    let reachability =
        NodeConfig::with_defaults("hub1", ServerId(1), network(4)).reachability_timeout_ms;
    tick_until(&mut m, 3_000 + reachability + 1_000);
    let out = input_at(&mut m, 0, query(1, 4, b"x"));
    assert_eq!(refused(&out).as_deref(), Some("unreachable"));
    // A direct peer is reachable.
    let out = input_at(&mut m, 0, query(2, 2, b"x"));
    assert_eq!(refused(&out), None);
}

/// A query cut off by a partition after it was sent never arrives; the querier's timeout says so after 10 s, and a
/// late answer (after the heal) is dropped.
#[test]
fn a_query_lost_in_a_partition_times_out() {
    let mut m = line();
    // Idle links close while the partition lasts.
    m.allow_close = true;
    m.block(2, 3);
    input_at(&mut m, 0, query(5, 4, b"x"));
    assert_eq!(query_frames_in(&m, 3), 0);
    assert_eq!(query_frames_in(&m, 2), 1);
    let sent = m.now_ms;
    tick_until(&mut m, sent + QUERY_EXPIRY_MS - 500);
    assert!(m.queries[0].is_empty());
    tick_until(&mut m, sent + QUERY_EXPIRY_MS + 500);
    assert_eq!(
        m.queries[0],
        vec![Output::QueryTimeout { id: RequestId(5) }]
    );
    assert_eq!(m.nodes[0].snapshot().counters.query_timeouts, 1);
    // hub4's answer arrives after all (e.g. after a heal).
    let link = *m
        .wiring
        .keys()
        .find(|&&(x, l)| x == 0 && m.wiring[&(x, l)].0 == 1)
        .map(|(_, l)| l)
        .expect("hub1-hub2 link");
    let late = Frame::QueryReply(QueryReplyFrame {
        origin: origin(4),
        to: origin(1),
        id: RequestId(5),
        ttl: 2,
        payload: b"late".to_vec(),
    });
    let out = m.nodes[0].handle(t(m.now_ms), bytes(link.0, &late));
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(m.nodes[0].snapshot().counters.query_replies_dropped, 1);
}

/// A node that is not the target forwards with one hop less, and drops a frame with no hop left.
#[test]
fn ttl_bounds_the_hops() {
    let mut n = node(2, 3);
    establish_peer(&mut n, 1, 1);
    establish_peer(&mut n, 3, 3);
    let frame = |id, ttl| {
        Frame::Query(QueryFrame {
            origin: origin(1),
            id: RequestId(id),
            to: ServerId(3),
            ttl,
            payload: b"q".to_vec(),
        })
    };
    let out = n.handle(t(5_000), bytes(1, &frame(1, 2)));
    let sent = sent_frames(&out);
    assert_eq!(sent.len(), 1, "{out:?}");
    assert_eq!(
        sent[&LinkId(3)],
        vec![Frame::Query(QueryFrame {
            ttl: 1,
            ..match frame(1, 2) {
                Frame::Query(q) => q,
                _ => unreachable!(),
            }
        })]
    );
    let out = n.handle(t(5_000), bytes(1, &frame(2, 1)));
    assert!(sent_frames(&out).is_empty(), "{out:?}");
    assert_eq!(n.snapshot().counters.query_ttl_dropped, 1);
    // A TTL above the member count is cut to it.
    let out = n.handle(t(5_000), bytes(1, &frame(3, u16::MAX)));
    match &sent_frames(&out)[&LinkId(3)][..] {
        [Frame::Query(q)] => assert_eq!(q.ttl, 2),
        other => panic!("{other:?}"),
    }
}

/// LinkUp to `peer` on `link` with its Hello.
fn establish_peer(n: &mut Node, link: u64, peer: u32) {
    n.up_with_preamble(t(1), LinkId(link), ServerId(peer));
    n.handle(t(1), bytes(link, &Frame::Hello(peer_hello(peer))));
}

#[test]
fn bad_query_frames_close_the_link() {
    let mut m = wired(2, &[(0, 1)]);
    m.allow_close = true;
    let link = *m
        .wiring
        .keys()
        .find(|&&(x, _)| x == 1)
        .map(|(_, l)| l)
        .expect("link");
    let big = Frame::QueryReply(QueryReplyFrame {
        origin: origin(1),
        to: origin(2),
        id: RequestId(1),
        ttl: 2,
        payload: vec![0; MAX_QUERY_PAYLOAD_BYTES + 1],
    });
    m.nodes[1].handle(t(m.now_ms), bytes(link.0, &big));
    let out = m.nodes[1].handle(t(m.now_ms), bytes(link.0, &big));
    assert!(out.is_empty(), "already closed: {out:?}");
    let mut n = node(1, 2);
    establish_peer(&mut n, 2, 2);
    let stranger = Frame::Query(QueryFrame {
        origin: OriginId {
            server: ServerId(99),
            incarnation: Incarnation(1),
        },
        id: RequestId(1),
        to: ServerId(1),
        ttl: 2,
        payload: Vec::new(),
    });
    let out = n.handle(t(10), bytes(2, &stranger));
    assert_eq!(
        out,
        vec![Output::Close {
            link: LinkId(2),
            reason: "unknown origin".into()
        }]
    );
    let mut n = node(1, 2);
    establish_peer(&mut n, 2, 2);
    let out = n.handle(
        t(10),
        bytes(
            2,
            &Frame::Query(QueryFrame {
                origin: origin(2),
                id: RequestId(1),
                to: ServerId(1),
                ttl: 2,
                payload: vec![0; MAX_QUERY_PAYLOAD_BYTES + 1],
            }),
        ),
    );
    assert_eq!(
        out,
        vec![Output::Close {
            link: LinkId(2),
            reason: "query too large".into()
        }]
    );
}

/// A reply for an older incarnation of this server is dropped (nobody else can take it); one for another server is
/// forwarded, not handed up.
#[test]
fn replies_for_another_incarnation_are_dropped() {
    let mut n = node(1, 3);
    establish_peer(&mut n, 2, 2);
    establish_peer(&mut n, 3, 3);
    let reply = |to: OriginId| {
        Frame::QueryReply(QueryReplyFrame {
            origin: origin(2),
            to,
            id: RequestId(1),
            ttl: 3,
            payload: Vec::new(),
        })
    };
    let old_me = OriginId {
        server: ServerId(1),
        incarnation: Incarnation(1),
    };
    let out = n.handle(t(10), bytes(2, &reply(old_me)));
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(n.snapshot().counters.query_replies_dropped, 1);
    let out = n.handle(t(10), bytes(2, &reply(origin(3))));
    assert_eq!(
        sent_frames(&out).keys().copied().collect::<Vec<_>>(),
        vec![LinkId(3)]
    );
}

/// Only the server a query was sent to may answer it: a reply from any other member (which saw the flooded query and
/// its id) is dropped and counted, and the real answer still gets through.
#[test]
fn only_the_queried_server_may_answer() {
    let mut m = line();
    let out = input_at(&mut m, 0, query(9, 4, b"WHOIS alice"));
    assert_eq!(refused(&out), None);
    // hub3 relayed the query and answers it first.
    input_at(
        &mut m,
        2,
        Input::QueryReply {
            to: origin(1),
            id: RequestId(9),
            payload: b"impostor".to_vec(),
        },
    );
    assert!(m.queries[0].is_empty(), "{:?}", m.queries[0]);
    assert_eq!(m.nodes[0].snapshot().counters.query_replies_dropped, 1);
    input_at(
        &mut m,
        3,
        Input::QueryReply {
            to: origin(1),
            id: RequestId(9),
            payload: b"311 alice".to_vec(),
        },
    );
    assert_eq!(
        m.queries[0],
        vec![Output::QueryReply {
            from: origin(4),
            id: RequestId(9),
            payload: b"311 alice".to_vec(),
        }]
    );
}
