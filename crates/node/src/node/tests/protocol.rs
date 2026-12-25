//! Mesh protocol negotiation: the preamble each side sends first, the version two builds settle on, refusal without a
//! common version, and every frame of a link (snapshots included) in its negotiated version. Two builds are played by
//! nodes offering different ranges, using the test-only protocol after the current one.

use super::*;
use crate::frame::{
    FrameError, ProtocolVersion, SnapshotChunk, SnapshotData, SnapshotRequest, TEST_NEXT_MARKER,
};

fn range(min: ProtocolVersion, max: ProtocolVersion) -> ProtocolRange {
    ProtocolRange { min, max }
}

/// A link handed over by an earlier build in a version this build no longer speaks gets nothing sent and is closed
/// at the next bytes, naming the version.
#[test]
fn a_handed_over_link_in_an_unspoken_version_is_closed() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let decoder: FrameDecoder =
        serde_json::from_value(serde_json::json!({ "buf": [], "version": 9 })).expect("decoder");
    n.links.get_mut(&LinkId(1)).expect("link").decoder = decoder;
    let out = inject(&mut n, 1, InjectOp::Probe { value: 1 });
    assert!(
        !out.iter().any(|o| matches!(o, Output::Send { .. })),
        "{out:?}"
    );
    let out = n.handle(t(20), bytes(1, &Frame::Hello(peer_hello(2))));
    assert_eq!(
        closes(&out),
        [(
            LinkId(1),
            "protocol 9 is not spoken by this build".to_string()
        )]
    );
}

const OLD: ProtocolVersion = ProtocolVersion::V2;
const NEXT: ProtocolVersion = ProtocolVersion::TEST_NEXT;

/// The preamble bytes a peer offering `protocols` sends.
fn preamble_of(protocols: ProtocolRange) -> Input {
    Input::Bytes {
        link: LinkId(1),
        data: Preamble {
            protocols,
            build: "peer build".into(),
        }
        .encode(),
    }
}

/// Every frame a node sent, decoded at `version`, by link.
fn frames_at(out: &[Output], version: ProtocolVersion) -> Vec<Frame> {
    let mut frames = Vec::new();
    for o in out {
        if let Output::Send { data, .. } = o
            && Preamble::parse(data).is_none()
        {
            let mut dec = FrameDecoder::at(version);
            dec.push(data);
            while let Some(f) = dec.next_frame().expect("frames of the negotiated version") {
                frames.push(f);
            }
        }
    }
    frames
}

/// Two nodes (hub1, hub2) offering `a` and `b`, linked; returns the mesh after the handshake ran.
/// Held at rules 1, so only the test's own events flow (no `ActivateRules`).
fn pair(a: ProtocolRange, b: ProtocolRange) -> Mesh {
    let mut m = Mesh::new_with(2, &[], |c| {
        c.max_rules_version = ircu3_core::rules::INITIAL_RULES;
    });
    m.nodes[0].protocols = a;
    m.nodes[1].protocols = b;
    m.allow_close = true;
    m.connect(0, 1);
    m.run();
    m
}

fn link_protocols(n: &Node) -> Vec<Option<u16>> {
    n.snapshot().links.iter().map(|l| l.protocol).collect()
}

#[test]
fn link_up_sends_only_the_preamble_and_the_hello_follows_the_peers() {
    let mut n = node(1, 3);
    let out = n.handle(
        t(1),
        Input::LinkUp {
            link: LinkId(1),
            peer: ServerId(2),
        },
    );
    let [Output::Send { link, data }] = out.as_slice() else {
        panic!("{out:?}");
    };
    assert_eq!(*link, LinkId(1));
    assert_eq!(
        Preamble::parse(data),
        Some(Preamble::ours(ProtocolRange::BUILD))
    );
    assert_eq!(link_protocols(&n), [None]);
    let out = n.handle(t(2), preamble_of(ProtocolRange::BUILD));
    let frames = frames_at(&out, ProtocolVersion::CURRENT);
    assert!(
        matches!(frames.as_slice(), [Frame::Hello(h)] if h.server == ServerId(1)),
        "{frames:?}"
    );
    assert_eq!(link_protocols(&n), [Some(ProtocolVersion::CURRENT.0)]);
    // The peer's Hello in the negotiated version establishes the link, and (protocol 3 on) the link gets this node's
    // message stream positions: only its own, nothing sent yet.
    let out = n.handle(t(3), bytes(1, &Frame::Hello(peer_hello(2))));
    let own = crate::frame::MsgPosition {
        origin: n.origin(),
        next: 1,
    };
    assert_eq!(
        frames_at(&out, ProtocolVersion::CURRENT),
        [Frame::MsgPositions(crate::frame::MsgPositions::new([own]))]
    );
    assert!(n.snapshot().links[0].established);
}

/// A rolling upgrade: a build that also speaks the next protocol links with an old one at the old protocol, and two
/// new builds link at the new one.
#[test]
fn overlapping_builds_link_at_the_highest_common_version() {
    let m = pair(range(OLD, NEXT), range(OLD, OLD));
    assert!(m.closed.is_empty(), "{:?}", m.closed);
    for n in &m.nodes {
        assert_eq!(link_protocols(n), [Some(OLD.0)]);
        assert!(n.snapshot().links[0].established);
    }
    let mut m = pair(range(OLD, NEXT), range(OLD, NEXT));
    assert!(m.closed.is_empty(), "{:?}", m.closed);
    for n in &m.nodes {
        assert_eq!(link_protocols(n), [Some(NEXT.0)]);
        assert!(n.snapshot().links[0].established);
    }
    // Events, acks and beacons flow in the new protocol's encoding.
    let before = m.received.clone();
    m.inject(0, 1, 42);
    m.run();
    m.tick_all(2_000);
    m.run();
    assert_eq!(m.received_since(&before)[1].len(), 1);
    assert_eq!(m.nodes[0].state().hash(), m.nodes[1].state().hash());
    assert!(
        m.kinds_in[0].contains_key(&3),
        "an ack: {:?}",
        m.kinds_in[0]
    );
    assert!(
        m.kinds_in[1].contains_key(&4),
        "a digest: {:?}",
        m.kinds_in[1]
    );
}

/// Builds without a common version refuse the link on both ends, naming both ranges.
#[test]
fn disjoint_builds_refuse_the_link() {
    let m = pair(range(NEXT, NEXT), range(OLD, OLD));
    let reasons: Vec<(usize, &str)> = m
        .closed
        .iter()
        .map(|(node, _, reason)| (*node, reason.as_str()))
        .collect();
    let build = Preamble::ours(ProtocolRange::BUILD).build;
    assert_eq!(
        reasons,
        [(
            1,
            format!(
                "no common mesh protocol: the peer speaks {NEXT}, this server {OLD} (peer build {build:?})"
            )
            .as_str()
        )],
        "the first node to read the other's preamble closes; the other sees the link go down"
    );
    for n in &m.nodes {
        assert!(n.snapshot().links.is_empty());
    }
    assert_eq!(m.nodes[1].snapshot().counters.protocol_mismatches, 1);

    // Either end refuses when it reads a preamble without a common version.
    let mut n = node(1, 3);
    n.handle(
        t(1),
        Input::LinkUp {
            link: LinkId(1),
            peer: ServerId(2),
        },
    );
    let out = n.handle(
        t(2),
        preamble_of(range(ProtocolVersion(6), ProtocolVersion(7))),
    );
    assert_eq!(
        closes(&out),
        [(
            LinkId(1),
            format!(
                "no common mesh protocol: the peer speaks 6 to 7, this server {} (peer build \"peer build\")",
                ProtocolRange::BUILD
            )
        )]
    );
    assert_eq!(n.snapshot().counters.protocol_mismatches, 1);
}

/// Protocol 1 is retired: a build that speaks it only is refused, naming both ranges.
#[test]
fn a_protocol_1_peer_is_refused() {
    let mut n = node(1, 3);
    n.handle(
        t(1),
        Input::LinkUp {
            link: LinkId(1),
            peer: ServerId(2),
        },
    );
    let v1 = ProtocolVersion(1);
    let out = n.handle(t(2), preamble_of(range(v1, v1)));
    assert_eq!(
        closes(&out),
        [(
            LinkId(1),
            "no common mesh protocol: the peer speaks 1, this server 2 to 3 (peer build \"peer build\")"
                .to_string()
        )]
    );
    assert!(n.snapshot().links.is_empty());
    assert_eq!(n.snapshot().counters.protocol_mismatches, 1);
}

/// A build from before the preamble starts with its Hello: refused at once.
#[test]
fn a_peer_without_a_preamble_is_refused() {
    let mut n = node(1, 3);
    n.handle(
        t(1),
        Input::LinkUp {
            link: LinkId(1),
            peer: ServerId(2),
        },
    );
    let mut old_hello = Frame::Hello(peer_hello(2)).encode();
    old_hello[4] = 2;
    let out = n.handle(
        t(2),
        Input::Bytes {
            link: LinkId(1),
            data: old_hello,
        },
    );
    assert_eq!(
        closes(&out),
        [(
            LinkId(1),
            FrameError::BadPreamble(
                "a protocol 2 frame came first (a build without version negotiation)".into()
            )
            .to_string()
        )]
    );
    assert!(n.snapshot().links.is_empty());
}

/// After the preamble, only frames of the negotiated version are taken.
#[test]
fn frames_of_another_version_close_the_link() {
    let mut n = node(1, 3);
    n.protocols = range(OLD, NEXT);
    n.handle(
        t(1),
        Input::LinkUp {
            link: LinkId(1),
            peer: ServerId(2),
        },
    );
    n.handle(t(2), preamble_of(range(OLD, NEXT)));
    // A Hello of this build's newest protocol on a link that negotiated the next.
    let out = n.handle(t(3), bytes(1, &Frame::Hello(peer_hello(2))));
    assert_eq!(
        closes(&out),
        [(
            LinkId(1),
            format!("bad protocol version {}", ProtocolVersion::CURRENT)
        )]
    );
}

/// A snapshot asked for on a link of the next protocol is encoded in it, chunk frames and snapshot bytes alike, and
/// loads at that version.
#[test]
fn snapshots_travel_in_the_links_protocol() {
    let mut n = node(1, 2);
    n.protocols = range(OLD, NEXT);
    n.handle(
        t(1),
        Input::LinkUp {
            link: LinkId(1),
            peer: ServerId(2),
        },
    );
    n.handle(t(1), preamble_of(range(OLD, NEXT)));
    let hello = Frame::Hello(peer_hello(2)).encode_as(NEXT);
    n.handle(
        t(1),
        Input::Bytes {
            link: LinkId(1),
            data: hello,
        },
    );
    let request = Frame::SnapshotRequest(SnapshotRequest {
        request_id: 7,
        blob: None,
    })
    .encode_as(NEXT);
    let out = n.handle(
        t(100),
        Input::Bytes {
            link: LinkId(1),
            data: request,
        },
    );
    let sends: Vec<&Vec<u8>> = out
        .iter()
        .filter_map(|o| match o {
            Output::Send { data, .. } => Some(data),
            _ => None,
        })
        .collect();
    assert!(!sends.is_empty());
    assert!(
        sends
            .iter()
            .all(|d| u16::from(d[4]) == NEXT.0 && d.last() == Some(&TEST_NEXT_MARKER))
    );
    let chunks: Vec<SnapshotChunk> = frames_at(&out, NEXT)
        .into_iter()
        .filter_map(|f| match f {
            Frame::Snapshot(c) => Some(c),
            _ => None,
        })
        .collect();
    assert_eq!(chunks.len(), 1);
    let data = SnapshotData::decode_as(&chunks[0].data, NEXT).expect("decode");
    assert_eq!(data.state_hash_at_end, n.log.hash());
    let loaded = crate::rebase::load_from(
        &chunks[0].data,
        NEXT,
        None,
        0,
        ServerId(2),
        None,
        ircu3_core::rules::SUPPORTED_MAX_RULES,
    )
    .expect("load");
    assert_eq!(loaded.hash(), n.log.hash());
}
