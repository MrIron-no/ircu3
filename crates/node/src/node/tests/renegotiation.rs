//! In-band renegotiation (`node/renegotiation.rs`): after a hot upgrade a link moves to the highest protocol both
//! ends now speak without being dropped. Hot upgrades are played by a handover (the node encoded and decoded, as the
//! host's blob carries it) followed by a wider range, the test-only protocol after the current one.

use super::*;
use crate::frame::{ProtocolFrame, ProtocolVersion};
use crate::node::renegotiation::{MAX_OFFERS, OFFER_RETRY_MS};

/// The protocol of a link before an upgrade: this build's newest.
const CUR: ProtocolVersion = ProtocolVersion::CURRENT;
const NEXT: ProtocolVersion = ProtocolVersion::TEST_NEXT;

/// A build that speaks this build's protocols and the test protocol after them.
const UPGRADED: ProtocolRange = ProtocolRange {
    min: ProtocolVersion::V1,
    max: NEXT,
};

/// A hot upgrade of `n` to a build speaking `protocols`: the node goes through a handover's encoding, then runs on the
/// new build's range.
fn hot_upgrade(n: &mut Node, protocols: ProtocolRange) {
    let blob = ircu3_core::encoding::encode(&*n);
    *n = ircu3_core::encoding::decode(&blob).expect("the handover decodes");
    assert_eq!(
        n.protocols(),
        ProtocolRange::BUILD,
        "the range is the build's"
    );
    n.set_protocols(protocols);
}

/// Every frame a node sent, each decoded at the version its header names.
fn frames(out: &[Output]) -> Vec<(LinkId, Frame)> {
    let mut frames = Vec::new();
    for o in out {
        if let Output::Send { link, data } = o
            && Preamble::parse(data).is_none()
        {
            let mut dec = FrameDecoder::at(ProtocolVersion(u16::from(data[4])));
            dec.push(data);
            while let Some(f) = dec.next_frame().expect("a valid frame") {
                frames.push((*link, f));
            }
        }
    }
    frames
}

/// The renegotiation frames among `out`.
fn protocol_frames(out: &[Output]) -> Vec<ProtocolFrame> {
    frames(out)
        .into_iter()
        .filter_map(|(_, f)| match f {
            Frame::Protocol(p) => Some(p),
            _ => None,
        })
        .collect()
}

/// The protocol each of `n`'s links is encoded at.
fn link_protocols(n: &Node) -> Vec<Option<u16>> {
    n.snapshot().links.iter().map(|l| l.protocol).collect()
}

/// Two linked nodes, hub1 and hub2, on builds speaking `a` and `b`, after the handshake.
fn pair(a: ProtocolRange, b: ProtocolRange) -> Mesh {
    let mut m = Mesh::new(2, &[]);
    m.nodes[0].set_protocols(a);
    m.nodes[1].set_protocols(b);
    m.connect(0, 1);
    m.run();
    m
}

/// Ticks both nodes every 500 ms from `from` to `to`.
fn tick_to(m: &mut Mesh, from: u64, to: u64) {
    let mut ms = from;
    while ms <= to {
        m.tick_all(ms);
        ms += 500;
    }
}

/// Renegotiation frames received by node `i`.
fn protocol_frames_in(m: &Mesh, i: usize) -> u32 {
    m.kinds_in[i].get(&13).copied().unwrap_or(0)
}

/// Events still flow both ways, and the two nodes agree.
fn assert_events_flow(m: &mut Mesh, from_ms: u64) {
    let before = m.received.clone();
    m.now_ms = from_ms;
    m.inject_op(0, 9_001, InjectOp::Probe { value: 41 }, from_ms);
    m.inject_op(1, 9_002, InjectOp::Probe { value: 42 }, from_ms);
    m.run();
    tick_to(m, from_ms, from_ms + 2_000);
    let got = m.received_since(&before);
    assert_eq!(got[0].len(), 1, "{got:?}");
    assert_eq!(got[1].len(), 1, "{got:?}");
    assert_eq!(m.nodes[0].state().hash(), m.nodes[1].state().hash());
}

/// The bytes `n` sends for a probe event it creates at `ms`.
fn probe(n: &mut Node, req: u64, ms: u64) -> Vec<Vec<u8>> {
    let out = n.handle(
        t(ms),
        Input::Inject {
            request: RequestId(req),
            op: InjectOp::Probe { value: req },
        },
    );
    out.into_iter()
        .filter_map(|o| match o {
            Output::Send { data, .. } => Some(data),
            _ => None,
        })
        .collect()
}

/// Both ends of a link are hot upgraded, one after the other: the first one's offer finds a peer that cannot go
/// higher, which answers with its range, so the offer is not repeated; the second one's offer is accepted and the link
/// moves to the new protocol without dropping. Both count the switch.
#[test]
fn a_hot_upgrade_of_both_ends_moves_the_link_up_without_dropping_it() {
    let mut m = pair(ProtocolRange::BUILD, ProtocolRange::BUILD);
    tick_to(&mut m, 500, 2_000);
    assert_eq!(link_protocols(&m.nodes[0]), [Some(CUR.0)]);

    hot_upgrade(&mut m.nodes[0], UPGRADED);
    tick_to(&mut m, 2_500, 20_000);
    assert!(m.closed.is_empty(), "{:?}", m.closed);
    assert_eq!(protocol_frames_in(&m, 1), 1, "one offer, answered");
    assert_eq!(protocol_frames_in(&m, 0), 1, "the old build's range");
    for n in &m.nodes {
        assert_eq!(link_protocols(n), [Some(CUR.0)]);
        assert_eq!(n.snapshot().counters.protocol_switches, 0);
    }

    hot_upgrade(&mut m.nodes[1], UPGRADED);
    tick_to(&mut m, 20_500, 22_000);
    assert!(m.closed.is_empty(), "{:?}", m.closed);
    assert_eq!(protocol_frames_in(&m, 0), 2, "hub2's offer");
    assert_eq!(protocol_frames_in(&m, 1), 2, "hub1's accept");
    for n in &m.nodes {
        assert_eq!(link_protocols(n), [Some(NEXT.0)]);
        assert_eq!(n.snapshot().counters.protocol_switches, 1);
        assert_eq!(
            n.links.values().next().map(|l| l.decoder.version()),
            Some(Some(NEXT))
        );
    }
    assert_events_flow(&mut m, 22_500);
    // Nothing more to offer.
    tick_to(&mut m, 25_000, 40_000);
    assert_eq!(protocol_frames_in(&m, 0) + protocol_frames_in(&m, 1), 4);
}

/// The exchange frame by frame: the accept goes out at the old version and everything after it at the new one; the
/// accepting end still reads the old version until the offering end's first frame of the new one.
#[test]
fn the_switch_happens_at_a_frame_boundary() {
    let mut m = pair(ProtocolRange::BUILD, UPGRADED);
    hot_upgrade(&mut m.nodes[0], UPGRADED);
    m.now_ms = 1_000;
    let out = tick(&mut m.nodes[0], 1_000);
    let offers: Vec<(LinkId, Frame)> = frames(&out)
        .into_iter()
        .filter(|(_, f)| matches!(f, Frame::Protocol(_)))
        .collect();
    assert_eq!(
        offers.iter().map(|(_, f)| f.clone()).collect::<Vec<_>>(),
        [Frame::Protocol(ProtocolFrame::Offer(UPGRADED))]
    );
    // hub2 reads the tick's frames (the offer among them) and accepts.
    let link0 = offers[0].0;
    let (_, link1) = m.wiring[&(0, link0)];
    let mut answer = Vec::new();
    for o in out {
        if let Output::Send { data, .. } = o {
            answer.extend(m.nodes[1].handle(t(1_000), Input::Bytes { link: link1, data }));
        }
    }
    let sent: Vec<&[u8]> = answer
        .iter()
        .filter_map(|o| match o {
            Output::Send { data, .. } => Some(data.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(
        protocol_frames(&answer),
        [ProtocolFrame::Accept(NEXT)],
        "{answer:?}"
    );
    // The accept at the old protocol, then the message stream positions at the new one.
    assert_eq!(
        sent.iter()
            .map(|d| (u16::from(d[4]), d[5]))
            .collect::<Vec<_>>()[sent.len() - 2..],
        [(CUR.0, 13), (NEXT.0, 14)],
        "the accept, at the old protocol"
    );
    assert_eq!(link_protocols(&m.nodes[1]), [Some(NEXT.0)]);
    let d = &m.nodes[1].links[&link1].decoder;
    assert_eq!((d.version(), d.switching_to()), (Some(CUR), Some(NEXT)));
    // A frame hub1 sent before it read the accept is still read at the old protocol.
    let early = probe(&mut m.nodes[0], 7, 1_001);
    assert!(!early.is_empty());
    for data in early {
        assert_eq!(u16::from(data[4]), CUR.0);
        let after = m.nodes[1].handle(t(1_001), Input::Bytes { link: link1, data });
        assert!(closes(&after).is_empty(), "{after:?}");
    }
    // hub1 reads the accept and moves at once; its next frame, at the new one, ends hub2's switch.
    let mut out = Vec::new();
    for o in answer {
        if let Output::Send { data, .. } = o {
            out.extend(m.nodes[0].handle(t(1_002), Input::Bytes { link: link0, data }));
        }
    }
    assert!(closes(&out).is_empty(), "{out:?}");
    assert_eq!(link_protocols(&m.nodes[0]), [Some(NEXT.0)]);
    assert_eq!(m.nodes[0].links[&link0].decoder.version(), Some(NEXT));
    let late = probe(&mut m.nodes[0], 8, 1_003);
    assert!(!late.is_empty());
    for data in late {
        assert_eq!(u16::from(data[4]), NEXT.0);
        m.nodes[1].handle(t(1_003), Input::Bytes { link: link1, data });
    }
    let d = &m.nodes[1].links[&link1].decoder;
    assert_eq!((d.version(), d.switching_to()), (Some(NEXT), None));
}

/// Both ends are hot upgraded before either ticks: their offers cross, each accepts the other's with the same
/// version, and each reads the other's accept as the end of its own switch.
#[test]
fn crossing_offers_meet_at_the_same_version() {
    let mut m = pair(ProtocolRange::BUILD, ProtocolRange::BUILD);
    hot_upgrade(&mut m.nodes[0], UPGRADED);
    hot_upgrade(&mut m.nodes[1], UPGRADED);
    tick_to(&mut m, 500, 3_000);
    assert!(m.closed.is_empty(), "{:?}", m.closed);
    assert_eq!(protocol_frames_in(&m, 0), 2, "an offer and an accept");
    assert_eq!(protocol_frames_in(&m, 1), 2, "an offer and an accept");
    for n in &m.nodes {
        assert_eq!(link_protocols(n), [Some(NEXT.0)]);
        let d = &n.links.values().next().expect("the link").decoder;
        assert_eq!((d.version(), d.switching_to()), (Some(NEXT), None));
        assert_eq!(n.snapshot().counters.protocol_switches, 1);
    }
    assert_events_flow(&mut m, 3_500);
}

/// A peer that never answers (its answers are lost) keeps the link: the offer is repeated after 1, 2, 4 and 8 s and
/// then no more.
#[test]
fn an_unanswered_offer_is_repeated_a_bounded_number_of_times() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.set_protocols(UPGRADED);
    let mut at = Vec::new();
    for ms in (500..=60_000).step_by(500) {
        let out = tick(&mut n, ms);
        assert!(closes(&out).is_empty(), "{ms}: {out:?}");
        for p in protocol_frames(&out) {
            assert_eq!(p, ProtocolFrame::Offer(UPGRADED));
            at.push(ms);
        }
    }
    assert_eq!(at.len(), MAX_OFFERS as usize);
    assert_eq!(OFFER_RETRY_MS, 1_000);
    assert_eq!(at, [500, 1_500, 3_500, 7_500, 15_500]);
    assert_eq!(link_protocols(&n), [Some(CUR.0)]);
    // An answer ends the round early.
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.set_protocols(UPGRADED);
    assert_eq!(protocol_frames(&tick(&mut n, 500)).len(), 1);
    let out = n.handle(
        t(600),
        bytes(
            1,
            &Frame::Protocol(ProtocolFrame::Offer(ProtocolRange::BUILD)),
        ),
    );
    assert_eq!(
        protocol_frames(&out),
        [],
        "a peer of a lower range is not answered"
    );
    for ms in (1_000..=30_000).step_by(500) {
        assert_eq!(protocol_frames(&tick(&mut n, ms)), [], "{ms}");
    }
}

/// An end that speaks no version above the link's never offers, and a node of a lower range answers an offer above
/// it with its own range (so the offering end stops), once.
#[test]
fn only_an_end_with_a_higher_version_offers() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    for ms in (500..=10_000).step_by(500) {
        assert_eq!(protocol_frames(&tick(&mut n, ms)), [], "{ms}");
    }
    let out = n.handle(
        t(10_100),
        bytes(1, &Frame::Protocol(ProtocolFrame::Offer(UPGRADED))),
    );
    assert_eq!(
        protocol_frames(&out),
        [ProtocolFrame::Offer(ProtocolRange::BUILD)]
    );
    assert_eq!(link_protocols(&n), [Some(CUR.0)]);
}

/// A node on a link at the test protocol (both ends speak it).
fn node_at_next() -> Node {
    let mut n = node(1, 3);
    n.set_protocols(UPGRADED);
    n.handle(
        t(1),
        Input::LinkUp {
            link: LinkId(1),
            peer: ServerId(2),
        },
    );
    n.handle(
        t(1),
        Input::Bytes {
            link: LinkId(1),
            data: Preamble {
                protocols: UPGRADED,
                build: "peer".into(),
            }
            .encode(),
        },
    );
    n.handle(
        t(1),
        Input::Bytes {
            link: LinkId(1),
            data: Frame::Hello(peer_hello(2)).encode_as(NEXT),
        },
    );
    assert_eq!(link_protocols(&n), [Some(NEXT.0)]);
    n
}

/// Never down in-band: an offer that would lower the link is not accepted, and an accept below the link's version,
/// above this build's range, or of a version it does not speak closes the link.
#[test]
fn a_link_never_moves_down_in_band() {
    let mut n = node_at_next();
    let offer = Frame::Protocol(ProtocolFrame::Offer(ProtocolRange::BUILD)).encode_as(NEXT);
    let out = n.handle(
        t(2),
        Input::Bytes {
            link: LinkId(1),
            data: offer,
        },
    );
    assert_eq!(out, vec![]);
    assert_eq!(link_protocols(&n), [Some(NEXT.0)]);
    for version in [CUR.0, NEXT.0 + 1] {
        let reason = format!(
            "protocol {version} accepted, but the link speaks {NEXT} and this server {UPGRADED}"
        );
        let mut n = node_at_next();
        let accept =
            Frame::Protocol(ProtocolFrame::Accept(ProtocolVersion(version))).encode_as(NEXT);
        let out = n.handle(
            t(2),
            Input::Bytes {
                link: LinkId(1),
                data: accept,
            },
        );
        assert_eq!(closes(&out), [(LinkId(1), reason)]);
    }
    // Before the Hello a renegotiation frame is a protocol error like any other frame.
    let mut n = node(1, 3);
    n.up_with_preamble(t(1), LinkId(1), ServerId(2));
    let out = n.handle(
        t(2),
        bytes(1, &Frame::Protocol(ProtocolFrame::Offer(UPGRADED))),
    );
    assert_eq!(closes(&out), [(LinkId(1), "expected hello".to_string())]);
}

/// The link drops after hub2 accepted but before hub1 read the accept: the next link negotiates the highest common
/// version from the preambles, and nothing is left of the switch.
#[test]
fn a_link_dropped_mid_switch_reconnects_at_the_highest_common_version() {
    let mut m = pair(ProtocolRange::BUILD, UPGRADED);
    hot_upgrade(&mut m.nodes[0], UPGRADED);
    m.now_ms = 1_000;
    let out = tick(&mut m.nodes[0], 1_000);
    m.absorb(0, out);
    // hub2 reads the offer and accepts; its accept is lost with the link.
    for (to, link, data) in std::mem::take(&mut m.queue) {
        m.nodes[to].handle(t(1_000), Input::Bytes { link, data });
    }
    assert_eq!(link_protocols(&m.nodes[1]), [Some(NEXT.0)]);
    assert_eq!(link_protocols(&m.nodes[0]), [Some(CUR.0)]);
    m.disconnect(0, 1);
    m.connect(0, 1);
    m.run();
    tick_to(&mut m, 1_500, 4_000);
    assert!(m.closed.is_empty(), "{:?}", m.closed);
    for n in &m.nodes {
        assert_eq!(link_protocols(n), [Some(NEXT.0)]);
    }
    assert_eq!(protocol_frames_in(&m, 0), 0, "no offer on the new link");
    assert_events_flow(&mut m, 4_500);
}

/// Both ends are handed over while a switch is pending (hub2 accepted, its accept not read yet): the decoder's
/// pending switch and the round travel with the link, the switch completes, and no new round starts.
#[test]
fn a_handover_mid_switch_completes_the_switch() {
    let mut m = pair(ProtocolRange::BUILD, UPGRADED);
    hot_upgrade(&mut m.nodes[0], UPGRADED);
    m.now_ms = 1_000;
    let out = tick(&mut m.nodes[0], 1_000);
    m.absorb(0, out);
    let mut answers = Vec::new();
    for (to, link, data) in std::mem::take(&mut m.queue) {
        answers.push(m.nodes[to].handle(t(1_000), Input::Bytes { link, data }));
    }
    let d = &m.nodes[1].links.values().next().expect("link").decoder;
    assert_eq!(d.switching_to(), Some(NEXT));
    // The same builds again: a hot reload of each.
    hot_upgrade(&mut m.nodes[1], UPGRADED);
    hot_upgrade(&mut m.nodes[0], UPGRADED);
    let d = &m.nodes[1].links.values().next().expect("link").decoder;
    assert_eq!(d.switching_to(), Some(NEXT), "carried by the handover");
    for out in answers {
        m.absorb(1, out);
    }
    m.run();
    tick_to(&mut m, 1_500, 20_000);
    assert!(m.closed.is_empty(), "{:?}", m.closed);
    for n in &m.nodes {
        assert_eq!(link_protocols(n), [Some(NEXT.0)]);
        let d = &n.links.values().next().expect("the link").decoder;
        assert_eq!((d.version(), d.switching_to()), (Some(NEXT), None));
    }
    assert_eq!(protocol_frames_in(&m, 0), 1, "the accept");
    assert_eq!(
        protocol_frames_in(&m, 1),
        0,
        "the offer was read before the handover"
    );
    assert_events_flow(&mut m, 20_500);
}

/// A link handed over by a build that did not record what it told the peer starts a round: its successor offers
/// once the link runs below its range.
#[test]
fn a_link_handed_over_without_a_record_offers() {
    let mut m = pair(ProtocolRange::BUILD, UPGRADED);
    for l in m.nodes[0].links.values_mut() {
        l.renegotiation = Default::default();
    }
    hot_upgrade(&mut m.nodes[0], UPGRADED);
    tick_to(&mut m, 500, 3_000);
    for n in &m.nodes {
        assert_eq!(link_protocols(n), [Some(NEXT.0)]);
    }
}
