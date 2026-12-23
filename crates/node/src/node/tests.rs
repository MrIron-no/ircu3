use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ircu3_core::event::Payload;
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::SessionId;

use super::*;
use crate::config::{LinkSpec, Member, NetworkConfig, Role};
use crate::frame::{Ack, Beacon, Bye, Digest, Frame, Preamble, ProtocolRange, ReplayRequest};
use crate::io::{AuditPage, InjectOp, RequestId, TimerId};

const T0: u64 = 1_767_225_600_000;

impl Node {
    /// `Input::LinkUp`, then the peer's preamble offering this build's protocols, so the link speaks the current
    /// protocol: the outputs of both without this node's own preamble (its Hello is among them).
    fn up_with_preamble(&mut self, now: Time, link: LinkId, peer: ServerId) -> Vec<Output> {
        let mut out = self.handle(now, Input::LinkUp { link, peer });
        out.extend(self.handle(
            now,
            Input::Bytes {
                link,
                data: Preamble::ours(ProtocolRange::BUILD).encode(),
            },
        ));
        out.retain(|o| !is_preamble(o));
        out
    }
}

/// A `Send` of this node's preamble.
fn is_preamble(o: &Output) -> bool {
    matches!(o, Output::Send { data, .. } if Preamble::parse(data).is_some())
}

fn t(ms: u64) -> Time {
    Time {
        wall_ms: T0 + ms,
        mono_ns: ms * 1_000_000,
    }
}

/// Members hub1..hubN (ids 1..N), fully meshed.
fn network(n: u32) -> NetworkConfig {
    let members = (1..=n)
        .map(|i| Member {
            name: format!("hub{i}"),
            id: ServerId(i),
            role: Role::Hub,
            address: Some(format!("hub{i}:7000")),
            cert_sha256: vec!["0".repeat(64)],
            key_sha256: Vec::new(),
            votes: None,
            client_address: None,
        })
        .collect();
    let mut links = Vec::new();
    for a in 1..=n {
        for b in a + 1..=n {
            links.push(LinkSpec {
                a: format!("hub{a}"),
                b: format!("hub{b}"),
            });
        }
    }
    NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members,
        links,
    }
}

fn node(id: u32, members: u32) -> Node {
    node_with(id, members, |_| {})
}

/// A node that started at genesis: its `JoinGrace` fired with no peer around (design
/// §7.10.10), so it is Ready.
fn genesis(mut n: Node) -> Node {
    let out = n.handle(
        t(0),
        Input::TimerFired {
            timer: TimerId::JoinGrace,
        },
    );
    assert_eq!(out, vec![], "no links yet: no fresh Hello");
    assert_eq!(n.phase, Phase::Ready);
    n
}

fn origin(s: u32) -> OriginId {
    OriginId {
        server: ServerId(s),
        incarnation: Incarnation(100 + u64::from(s)),
    }
}

fn peer_hello(s: u32) -> Hello {
    Hello {
        server: ServerId(s),
        incarnation: Incarnation(100 + u64::from(s)),
        max_rules_version: 2,
        active_rules_version: 1,
        seq_vector: BTreeMap::new(),
        ready: true,
        pruned: BTreeMap::new(),
        votes: 0,
        lowest_hub: ServerId(u32::MAX),
        branch: None,
        side: None,
    }
}

fn bytes(link: u64, f: &Frame) -> Input {
    Input::Bytes {
        link: LinkId(link),
        data: f.encode(),
    }
}

/// LinkUp to `peer` on `link`, then the peer's Hello: the link is established.
fn establish(n: &mut Node, link: u64, peer: u32) {
    n.up_with_preamble(t(1), LinkId(link), ServerId(peer));
    let out = n.handle(t(1), bytes(link, &Frame::Hello(peer_hello(peer))));
    assert_eq!(
        without_positions(out),
        vec![],
        "a hello with nothing to replay must not trigger output"
    );
}

/// `out` without the `Send` of this node's message stream positions (protocol 3 on), which the peer's Hello
/// triggers; asserts there is one at most.
fn without_positions(out: Vec<Output>) -> Vec<Output> {
    let is_positions = |o: &Output| {
        matches!(o, Output::Send { data, .. }
            if Preamble::parse(data).is_none() && data.get(5) == Some(&14))
    };
    assert!(
        out.iter().filter(|o| is_positions(o)).count() <= 1,
        "{out:?}"
    );
    out.into_iter().filter(|o| !is_positions(o)).collect()
}

/// Stamps increase with `seq` (as an origin's HLC guarantees): `(T0 + 5, seq - 1)`.
fn probe_event(s: u32, seq: u64, value: u64) -> Event {
    Event {
        origin: origin(s),
        seq,
        stamp: Stamp {
            wall_ms: T0 + 5,
            counter: u32::try_from(seq - 1).expect("small seq"),
            server: ServerId(s),
            incarnation: Incarnation(100 + u64::from(s)),
        },
        session: None,
        payload: Payload::Probe { value },
    }
}

fn inject(n: &mut Node, req: u64, op: InjectOp) -> Vec<Output> {
    n.handle(
        t(10),
        Input::Inject {
            request: RequestId(req),
            op,
        },
    )
}

/// Decodes every frame carried by Send outputs, grouped by link.
fn sent_frames(out: &[Output]) -> BTreeMap<LinkId, Vec<Frame>> {
    let mut by_link: BTreeMap<LinkId, Vec<Frame>> = BTreeMap::new();
    for o in out {
        if let Output::Send { link, data } = o
            && Preamble::parse(data).is_none()
        {
            let mut dec = FrameDecoder::new();
            dec.push(data);
            while let Some(f) = dec.next_frame().expect("node sends valid frames") {
                by_link.entry(*link).or_default().push(f);
            }
        }
    }
    by_link
}

/// `data` (one `Send`) without its `Event` frames; a preamble passes as it is.
fn without_events(data: Vec<u8>) -> Vec<u8> {
    if Preamble::parse(&data).is_some() {
        return data;
    }
    let version = crate::frame::ProtocolVersion(u16::from(data[4]));
    let mut dec = FrameDecoder::at(version);
    dec.push(&data);
    let mut kept = Vec::new();
    while let Some(f) = dec.next_frame().expect("node sends valid frames") {
        if !matches!(f, Frame::Event(_)) {
            kept.extend(f.encode_as(version));
        }
    }
    kept
}

fn closes(out: &[Output]) -> Vec<(LinkId, String)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Close { link, reason } => Some((*link, reason.clone())),
            _ => None,
        })
        .collect()
}

fn created_event(out: &[Output]) -> Event {
    match out.first() {
        Some(Output::Created { event, .. }) => event.clone(),
        other => panic!("expected Created, got {other:?}"),
    }
}

#[test]
fn new_starts_joining_and_arms_beacon_and_join_grace_timers() {
    let cfg = NodeConfig::with_defaults("hub1", ServerId(1), network(2));
    let (n, out) = Node::new(cfg, Incarnation(101), t(3));
    assert_eq!(
        out,
        vec![
            Output::SetTimer {
                timer: TimerId::Beacon,
                at_mono_ns: 3_000_000 + 500_000_000,
            },
            Output::SetTimer {
                timer: TimerId::JoinGrace,
                at_mono_ns: 3_000_000 + 2_000_000_000,
            },
        ]
    );
    assert_eq!(n.origin(), origin(1));
    let snap = n.snapshot();
    assert_eq!(snap.phase, Phase::Joining);
    assert!(!snap.ready);
    assert_eq!(snap.pruned, BTreeMap::new());
    assert_eq!(snap.server_name, "hub1");
    assert_eq!(snap.server_id, ServerId(1));
    assert_eq!(snap.incarnation, Incarnation(101));
    assert_eq!(snap.rules_version, 1);
    assert_eq!(
        snap.max_rules_version,
        crate::config::DEFAULT_MAX_RULES_VERSION
    );
    assert_eq!(snap.reachable, vec![ServerId(1)]);
    assert!(snap.links.is_empty());
    assert_eq!(snap.log_len, 0);
}

#[test]
fn accessors_match_snapshot() {
    let cfg = NodeConfig::with_defaults("hub1", ServerId(1), network(2));
    let (mut n, _) = Node::new(cfg, Incarnation(101), t(0));
    assert_eq!(n.phase(), Phase::Joining);
    assert!(!n.ready());
    assert_eq!(n.state(), &n.snapshot().state);
    assert_eq!(n.established_links(), 0);
    n = genesis(n);
    assert_eq!(n.phase(), Phase::Ready);
    assert!(n.ready());
    establish(&mut n, 7, 2);
    let snap = n.snapshot();
    assert_eq!(n.state(), &snap.state);
    assert_eq!(n.ready(), snap.ready);
    assert_eq!(
        n.established_links(),
        snap.links.iter().filter(|l| l.established).count() as u64
    );
    assert_eq!(n.established_links(), 1);
}

#[test]
fn link_up_sends_hello() {
    let mut n = node(1, 3);
    let out = n.up_with_preamble(t(1), LinkId(7), ServerId(2));
    assert_eq!(out.len(), 1);
    assert_eq!(
        sent_frames(&out).get(&LinkId(7)),
        Some(&vec![Frame::Hello(Hello {
            server: ServerId(1),
            incarnation: Incarnation(101),
            max_rules_version: crate::config::DEFAULT_MAX_RULES_VERSION,
            active_rules_version: 1,
            seq_vector: BTreeMap::new(),
            ready: true,
            pruned: BTreeMap::new(),
            // Only itself is reachable, and every member of `network` is a hub.
            votes: 1,
            lowest_hub: ServerId(1),
            branch: None,
            side: None,
        }),])
    );
    let snap = n.snapshot();
    assert_eq!(snap.links.len(), 1);
    assert!(!snap.links[0].established);
    assert_eq!(snap.links[0].peer_incarnation, None);
}

#[test]
fn link_up_from_unknown_or_self_is_closed() {
    let mut n = node(1, 3);
    for peer in [9, 1] {
        let out = n.up_with_preamble(t(1), LinkId(u64::from(peer)), ServerId(peer));
        assert_eq!(
            out,
            vec![Output::Close {
                link: LinkId(u64::from(peer)),
                reason: "unknown server".into(),
            }]
        );
    }
    assert!(n.snapshot().links.is_empty());
}

#[test]
fn hello_establishes_link() {
    let mut n = node(1, 3);
    establish(&mut n, 4, 2);
    let snap = n.snapshot();
    assert_eq!(snap.links.len(), 1);
    assert!(snap.links[0].established);
    assert_eq!(snap.links[0].peer, ServerId(2));
    assert_eq!(snap.links[0].peer_incarnation, Some(Incarnation(102)));
    // Reachability comes from beacons only.
    assert_eq!(snap.reachable, vec![ServerId(1)]);
}

#[test]
fn first_frame_must_be_hello() {
    let mut n = node(1, 3);
    n.up_with_preamble(t(1), LinkId(1), ServerId(2));
    let out = n.handle(t(2), bytes(1, &Frame::Event(probe_event(2, 1, 5))));
    assert_eq!(closes(&out), vec![(LinkId(1), "expected hello".into())]);
    assert!(n.snapshot().links.is_empty());
    assert!(n.snapshot().state.probes.is_empty());
}

#[test]
fn hello_server_mismatch_closes() {
    let mut n = node(1, 3);
    n.up_with_preamble(t(1), LinkId(1), ServerId(2));
    let out = n.handle(t(2), bytes(1, &Frame::Hello(peer_hello(3))));
    assert_eq!(
        closes(&out),
        vec![(LinkId(1), "hello server mismatch".into())]
    );
    assert!(n.snapshot().links.is_empty());
}

#[test]
fn duplicate_hello_closes() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let out = n.handle(t(2), bytes(1, &Frame::Hello(peer_hello(2))));
    assert_eq!(closes(&out), vec![(LinkId(1), "duplicate hello".into())]);
    assert!(n.snapshot().links.is_empty());
}

#[test]
fn bye_closes_with_reason() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let bye = Frame::Bye(Bye {
        reason: "shutdown".into(),
    });
    let out = n.handle(t(2), bytes(1, &bye));
    assert_eq!(closes(&out), vec![(LinkId(1), "peer bye: shutdown".into())]);
    assert!(n.snapshot().links.is_empty());
}

#[test]
fn frame_error_closes_link_and_stops() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    // A bad frame followed by a good event: the event must not be processed.
    let mut data = vec![0, 0, 0, 3, crate::frame::PROTOCOL_VERSION, 42, 0];
    data.extend(Frame::Event(probe_event(2, 1, 5)).encode());
    let out = n.handle(
        t(2),
        Input::Bytes {
            link: LinkId(1),
            data,
        },
    );
    assert_eq!(
        closes(&out),
        vec![(LinkId(1), "unknown frame kind 42".into())]
    );
    assert!(n.snapshot().links.is_empty());
    assert!(n.snapshot().state.probes.is_empty());
}

#[test]
fn frames_after_close_in_same_bytes_are_dropped() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let mut data = Frame::Bye(Bye { reason: "x".into() }).encode();
    data.extend(Frame::Event(probe_event(2, 1, 5)).encode());
    let out = n.handle(
        t(2),
        Input::Bytes {
            link: LinkId(1),
            data,
        },
    );
    assert_eq!(out.len(), 1);
    assert!(n.snapshot().state.probes.is_empty());
}

#[test]
fn bytes_on_unknown_link_are_ignored() {
    let mut n = node(1, 3);
    let out = n.handle(t(2), bytes(9, &Frame::Hello(peer_hello(2))));
    assert_eq!(out, vec![]);
}

#[test]
fn link_down_removes_link() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    assert_eq!(n.handle(t(2), Input::LinkDown { link: LinkId(1) }), vec![]);
    let snap = n.snapshot();
    assert_eq!(snap.links.len(), 1);
    assert_eq!(snap.links[0].link, LinkId(2));
    // Later events no longer go to the removed link.
    let out = inject(&mut n, 1, InjectOp::Probe { value: 1 });
    assert_eq!(
        sent_frames(&out).keys().copied().collect::<Vec<_>>(),
        vec![LinkId(2)]
    );
    // LinkDown for an unknown link is a no-op.
    assert_eq!(n.handle(t(3), Input::LinkDown { link: LinkId(1) }), vec![]);
}

#[test]
fn inject_before_any_link_creates_without_send_and_awaits_ack() {
    let mut n = node(1, 3);
    let out = inject(&mut n, 7, InjectOp::Probe { value: 42 });
    let ev = Event {
        origin: origin(1),
        seq: 1,
        stamp: Stamp {
            wall_ms: T0 + 10,
            counter: 0,
            server: ServerId(1),
            incarnation: Incarnation(101),
        },
        session: None,
        payload: Payload::Probe { value: 42 },
    };
    assert_eq!(
        out,
        vec![
            Output::Created {
                request: Some(RequestId(7)),
                origin: origin(1),
                seq: 1,
                event: ev.clone(),
            },
            Output::SetTimer {
                timer: TimerId::AckTimeout { seq: 1 },
                at_mono_ns: 2_010 * MS,
            },
            Output::StateChanged {
                inserted: vec![ev.clone()],
                full: false,
                in_order: true,
            },
        ]
    );
    let snap = n.snapshot();
    assert!(snap.state.probes.contains(&(origin(1), 42)));
    assert_eq!(snap.seq_vector.get(&origin(1)), Some(&1));
    assert_eq!(snap.log_len, 1);
    assert_eq!(snap.counters.events_created, 1);
    assert_eq!(snap.counters.events_applied, 1);
    assert_eq!(snap.counters.bytes_sent, 0);
    assert_eq!(
        n.audit(0),
        AuditPage {
            next: 1,
            events: vec![ev]
        }
    );
}

#[test]
fn inject_not_sent_to_unestablished_link() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.up_with_preamble(t(1), LinkId(2), ServerId(3));
    let out = inject(&mut n, 1, InjectOp::Probe { value: 1 });
    assert_eq!(
        sent_frames(&out).keys().copied().collect::<Vec<_>>(),
        vec![LinkId(1)]
    );
}

#[test]
fn own_seq_counts_from_one_and_stamps_increase() {
    let mut n = node(1, 3);
    let mut stamps = Vec::new();
    for (i, v) in [5u64, 6, 7].into_iter().enumerate() {
        let ev = created_event(&inject(&mut n, i as u64, InjectOp::Probe { value: v }));
        assert_eq!(ev.seq, i as u64 + 1);
        stamps.push(ev.stamp);
    }
    // Same wall clock for all three: the counter breaks the tie.
    assert_eq!(
        stamps
            .iter()
            .map(|s| (s.wall_ms, s.counter))
            .collect::<Vec<_>>(),
        vec![(T0 + 10, 0), (T0 + 10, 1), (T0 + 10, 2)]
    );
    let page = n.audit(1);
    assert_eq!(page.next, 3);
    assert_eq!(
        page.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![2, 3]
    );
    let empty = AuditPage {
        next: 3,
        events: vec![],
    };
    assert_eq!(n.audit(3), empty);
    assert_eq!(n.audit(99), empty);
}

/// Without the audit a node keeps no copy of its own events (they grew without bound); it still
/// counts them, and still drops a forged own event above its last seq.
#[test]
fn without_the_audit_own_events_are_not_kept() {
    let mut n = node_with(1, 3, |c| c.audit_own_events = false);
    establish(&mut n, 1, 2);
    for v in 0..50u64 {
        inject(&mut n, v, InjectOp::Probe { value: v });
    }
    assert!(n.own.created.is_empty(), "nothing kept");
    assert_eq!(
        n.audit(0),
        AuditPage {
            next: 50,
            events: vec![],
        }
    );
    assert_eq!(n.snapshot().state.probes.len(), 50, "the log holds them");
    // Seq 51 was never ours.
    let mut forged = probe_event(1, 51, 999);
    forged.stamp.wall_ms = T0 + 20;
    n.handle(t(3), bytes(1, &Frame::Event(forged)));
    assert!(!n.snapshot().state.probes.contains(&(origin(1), 999)));
    assert_eq!(n.counters.forged_own_dropped, 1);
}

#[test]
fn own_stamp_follows_observed_stamps() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    // A received event stamped ahead of the local clock is observed.
    let mut ev = probe_event(2, 1, 5);
    ev.stamp.wall_ms = T0 + 1_000;
    ev.stamp.counter = 4;
    n.handle(t(2), bytes(1, &Frame::Event(ev)));
    let ev = created_event(&inject(&mut n, 1, InjectOp::Probe { value: 1 }));
    assert_eq!((ev.stamp.wall_ms, ev.stamp.counter), (T0 + 1_000, 5));
    // Once the wall clock passes it, the counter resets.
    let out = n.handle(
        t(2_000),
        Input::Inject {
            request: RequestId(2),
            op: InjectOp::Probe { value: 2 },
        },
    );
    let ev = created_event(&out);
    assert_eq!((ev.stamp.wall_ms, ev.stamp.counter), (T0 + 2_000, 0));
}

#[test]
fn probe_floods_to_all_links_once() {
    let mut n = node(1, 4);
    establish(&mut n, 10, 2);
    establish(&mut n, 11, 3);
    establish(&mut n, 12, 4);
    let sent_before = n.snapshot().counters.bytes_sent;
    let out = inject(&mut n, 1, InjectOp::Probe { value: 9 });
    let ev = created_event(&out);
    let frames = sent_frames(&out);
    assert_eq!(frames.len(), 3);
    for link in [10, 11, 12] {
        assert_eq!(
            frames.get(&LinkId(link)),
            Some(&vec![Frame::Event(ev.clone())]),
            "link {link}"
        );
    }
    // Sends are in ascending LinkId order, after Created and the ack timer.
    let order: Vec<String> = out
        .iter()
        .map(|o| match o {
            Output::Send { link, .. } => format!("send{}", link.0),
            Output::Created { .. } => "created".into(),
            Output::SetTimer {
                timer: TimerId::AckTimeout { seq: 1 },
                ..
            } => "ack-timer".into(),
            Output::StateChanged { .. } => "state-changed".into(),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(
        order,
        [
            "created",
            "ack-timer",
            "send10",
            "send11",
            "send12",
            "state-changed"
        ]
    );
    let sent: u64 = out
        .iter()
        .map(|o| match o {
            Output::Send { data, .. } => data.len() as u64,
            _ => 0,
        })
        .sum();
    assert_eq!(n.snapshot().counters.bytes_sent - sent_before, sent);
}

#[test]
fn received_event_is_applied_and_forwarded_to_other_links() {
    let mut n = node(1, 4);
    establish(&mut n, 10, 2);
    establish(&mut n, 11, 3);
    establish(&mut n, 12, 4);
    let ev = probe_event(2, 1, 77);
    let out = n.handle(t(5), bytes(10, &Frame::Event(ev.clone())));
    let frames = sent_frames(&out);
    assert_eq!(
        frames.keys().copied().collect::<Vec<_>>(),
        vec![LinkId(10), LinkId(11), LinkId(12)]
    );
    // The sender gets the ack, the other links the event.
    assert_eq!(
        frames[&LinkId(10)],
        vec![Frame::Ack(Ack {
            origin: origin(2),
            seq: 1
        })]
    );
    assert_eq!(frames[&LinkId(11)], vec![Frame::Event(ev.clone())]);
    assert_eq!(frames[&LinkId(12)], vec![Frame::Event(ev.clone())]);
    assert_eq!(
        out.len(),
        4,
        "only the ack, the two forwards and the state change: {out:?}"
    );
    assert_eq!(
        out.last(),
        Some(&Output::StateChanged {
            inserted: vec![ev],
            full: false,
            in_order: true,
        })
    );
    let snap = n.snapshot();
    assert!(snap.state.probes.contains(&(origin(2), 77)));
    assert_eq!(snap.seq_vector.get(&origin(2)), Some(&1));
    assert_eq!(snap.counters.events_applied, 1);
    // Foreign events are not in this node's audit.
    assert_eq!(n.audit(0).next, 0);
}

#[test]
fn duplicate_event_not_forwarded() {
    let mut n = node(1, 4);
    establish(&mut n, 10, 2);
    establish(&mut n, 11, 3);
    establish(&mut n, 12, 4);
    let ev = probe_event(2, 1, 77);
    n.handle(t(5), bytes(10, &Frame::Event(ev.clone())));
    // Same (origin, seq) arriving again on another link, even with a different body.
    let mut again = ev.clone();
    again.payload = Payload::Probe { value: 78 };
    assert_eq!(n.handle(t(6), bytes(11, &Frame::Event(again))), vec![]);
    // Again from hub2, its origin: re-acked (lost-ack recovery), never forwarded.
    assert_eq!(
        n.handle(t(6), bytes(10, &Frame::Event(ev))),
        vec![Output::Send {
            link: LinkId(10),
            data: ack_frame(2, 1).encode(),
        }]
    );
    let snap = n.snapshot();
    assert_eq!(snap.counters.duplicates_dropped, 2);
    assert_eq!(snap.counters.events_applied, 1);
    assert_eq!(snap.state.probes.len(), 1);
}

#[test]
fn own_event_echo_is_duplicate() {
    let mut n = node(1, 3);
    establish(&mut n, 10, 2);
    establish(&mut n, 11, 3);
    let out = inject(&mut n, 1, InjectOp::Probe { value: 9 });
    let ev = sent_frames(&out)[&LinkId(10)][0].clone();
    assert_eq!(n.handle(t(11), bytes(11, &ev)), vec![]);
    assert_eq!(n.snapshot().counters.duplicates_dropped, 1);
}

#[test]
fn split_and_coalesced_bytes_inputs() {
    let mut n = node(1, 3);
    n.up_with_preamble(t(1), LinkId(1), ServerId(2));
    let mut data = Frame::Hello(peer_hello(2)).encode();
    data.extend(Frame::Event(probe_event(2, 1, 1)).encode());
    data.extend(Frame::Event(probe_event(2, 2, 2)).encode());
    let half = data.len() / 2;
    for part in [&data[..half], &data[half..]] {
        n.handle(
            t(2),
            Input::Bytes {
                link: LinkId(1),
                data: part.to_vec(),
            },
        );
    }
    let snap = n.snapshot();
    assert_eq!(snap.seq_vector.get(&origin(2)), Some(&2));
    let preamble = Preamble::ours(ProtocolRange::BUILD).encode().len();
    assert_eq!(snap.counters.bytes_received, (preamble + data.len()) as u64);
}

#[test]
fn seq_vector_is_contiguous_prefix() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    for seq in [1, 2, 4] {
        n.handle(t(2), bytes(1, &Frame::Event(probe_event(2, seq, seq))));
    }
    let snap = n.snapshot();
    assert_eq!(snap.seq_vector.get(&origin(2)), Some(&2));
    // seq 4 waits in the pending buffer, outside the log.
    assert_eq!(snap.log_len, 2);
    // A Hello sent after that carries the same seq vector.
    let out = n.up_with_preamble(t(3), LinkId(2), ServerId(3));
    match &sent_frames(&out)[&LinkId(2)][0] {
        Frame::Hello(h) => assert_eq!(h.seq_vector, snap.seq_vector),
        other => panic!("expected Hello, got {other:?}"),
    }
}

#[test]
fn unhandled_frames_and_timers_are_ignored() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let ack = Frame::Ack(Ack {
        origin: origin(1),
        seq: 1,
    });
    assert_eq!(n.handle(t(2), bytes(1, &ack)), vec![]);
    for timer in [TimerId::SnapshotTimeout, TimerId::JoinGrace] {
        assert_eq!(n.handle(t(2), Input::TimerFired { timer }), vec![]);
    }
    assert_eq!(n.snapshot().links.len(), 1);
}

#[test]
fn node_serde_roundtrip_preserves_behaviour() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    inject(&mut n, 1, InjectOp::Probe { value: 3 });
    // A pending event and an armed gap request are part of the state too.
    n.handle(t(12), bytes(1, &Frame::Event(probe_event(2, 2, 2))));
    // The core `Log` has struct-keyed maps, so JSON cannot carry a `Node`; postcard can.
    let bin = ircu3_core::encoding::encode(&n);
    let mut copy: Node = ircu3_core::encoding::decode(&bin).expect("deserialize");
    assert_eq!(copy.snapshot(), n.snapshot());
    let a = inject(&mut n, 2, InjectOp::Probe { value: 4 });
    let b = inject(&mut copy, 2, InjectOp::Probe { value: 4 });
    assert_eq!(a, b);
    let gap_fill = bytes(1, &Frame::Event(probe_event(2, 1, 1)));
    assert_eq!(
        n.handle(t(13), gap_fill.clone()),
        copy.handle(t(13), gap_fill)
    );
    assert_eq!(copy.snapshot(), n.snapshot());
    assert_eq!(gap_retry(&mut n, 1_012, 2), gap_retry(&mut copy, 1_012, 2));
}

/// The summary and overview a node builds in place equal, field for field and byte for byte in JSON, those built
/// from its snapshot; and its state's user index is in step with the users (the brief summary counts users per
/// server from it).
fn assert_summary_matches_snapshot(n: &Node) {
    use crate::summary::{Overview, summarize, summarize_brief};
    let snap = n.snapshot();
    let json = |s: &crate::summary::Summary| serde_json::to_string(s).expect("json");
    let (full, brief) = (n.summary(true), n.summary(false));
    assert_eq!(full, summarize(&snap));
    assert_eq!(json(&full), json(&summarize(&snap)));
    assert_eq!(brief, summarize_brief(&snap));
    assert_eq!(json(&brief), json(&summarize_brief(&snap)));
    assert_eq!(n.overview(false), Overview::of_snapshot(&snap, false));
    let state = n.state();
    assert!(
        state.user_index.users_by_owner(&state.users).is_some(),
        "user index behind the users"
    );
}

/// Hand-wired nodes: every Send is delivered (FIFO) to the node on the other end of its link.
struct Mesh {
    nodes: Vec<Node>,
    /// Server id of each node.
    ids: Vec<ServerId>,
    /// (node index, link) -> (peer node index, peer's link id).
    wiring: BTreeMap<(usize, LinkId), (usize, LinkId)>,
    queue: VecDeque<(usize, LinkId, Vec<u8>)>,
    /// Per receiving node: how often each (origin, seq) arrived in an Event frame.
    received: Vec<BTreeMap<(OriginId, u64), u32>>,
    /// Virtual time (ms) at which `run` delivers.
    now_ms: u64,
    /// Node index pairs `(low, high)` whose link silently drops every Send (a partition).
    blocked: BTreeSet<(usize, usize)>,
    /// Next `LinkId` handed out by `connect` (above every id `new` assigns).
    next_link: u64,
    /// Per receiving node: how often each (origin, seq) arrived in an Ack frame.
    acks: Vec<BTreeMap<(OriginId, u64), u32>>,
    /// Per node: every `Confirmed` / `ConfirmTimeout` output as `(confirmed, request, seq)`.
    finals: Vec<Vec<(bool, Option<RequestId>, u64)>>,
    /// Closes seen as `(node, link, reason)`; `absorb` panics on a close unless `allow_close`.
    closed: Vec<(usize, LinkId, String)>,
    allow_close: bool,
    /// Per node: every `Deliver`ed message, in order.
    delivered: Vec<Vec<crate::io::Message>>,
    /// Per node: every `NetworkChanged` config, in order.
    net_changes: Vec<Vec<NetworkConfig>>,
    /// Per node: every `Query`, `QueryReply`, `QueryTimeout` and `Dial` output, in order.
    queries: Vec<Vec<Output>>,
    /// Per receiving node: how many frames of each kind arrived.
    kinds_in: Vec<BTreeMap<u8, u32>>,
    /// Nodes that every `Event` frame sent to is dropped for (a node that hears beacons but falls behind on events).
    deaf: BTreeSet<usize>,
    /// Node index pairs `(low, high)` whose link lags: what is sent on it waits in `parked` until `resume`.
    paused: BTreeSet<(usize, usize)>,
    /// Sends held on paused links, in order: `(to, to_link, data)`, with the sender.
    parked: Vec<(usize, usize, LinkId, Vec<u8>)>,
    /// Per node: every `HeldMessagesDropped` output, in order.
    held_dropped: Vec<Vec<Output>>,
    /// Per node: every operator note (`Node::take_mesh_notes`), in order.
    notes: Vec<Vec<MeshNote>>,
}

impl Mesh {
    /// Nodes hub1..hubN; `edges` are 0-based node index pairs.
    fn new(n: u32, edges: &[(usize, usize)]) -> Mesh {
        Mesh::new_with(n, edges, |_| {})
    }

    /// `new` with every node's config edited by `edit`.
    fn new_with(n: u32, edges: &[(usize, usize)], edit: impl Fn(&mut NodeConfig)) -> Mesh {
        Mesh::with_network(&network(n), edges, edit)
    }

    /// One node per member of `net` (in member order, incarnation `100 + id`); `edges` are
    /// node index pairs.
    fn with_network(
        net: &NetworkConfig,
        edges: &[(usize, usize)],
        edit: impl Fn(&mut NodeConfig),
    ) -> Mesh {
        let n = net.members.len();
        let nodes = net
            .members
            .iter()
            .map(|mb| {
                let mut cfg = NodeConfig::with_defaults(&mb.name, mb.id, net.clone());
                edit(&mut cfg);
                genesis(Node::new(cfg, Incarnation(100 + u64::from(mb.id.0)), t(0)).0)
            })
            .collect();
        let mut m = Mesh {
            nodes,
            ids: net.members.iter().map(|mb| mb.id).collect(),
            wiring: BTreeMap::new(),
            queue: VecDeque::new(),
            received: vec![BTreeMap::new(); n],
            now_ms: 20,
            blocked: BTreeSet::new(),
            next_link: 1_000,
            acks: vec![BTreeMap::new(); n],
            finals: vec![Vec::new(); n],
            closed: Vec::new(),
            allow_close: false,
            delivered: vec![Vec::new(); n],
            net_changes: vec![Vec::new(); n],
            queries: vec![Vec::new(); n],
            kinds_in: vec![BTreeMap::new(); n],
            deaf: BTreeSet::new(),
            paused: BTreeSet::new(),
            parked: Vec::new(),
            held_dropped: vec![Vec::new(); n],
            notes: vec![Vec::new(); n],
        };
        for (k, &(a, b)) in edges.iter().enumerate() {
            let (la, lb) = (LinkId(k as u64 * 2), LinkId(k as u64 * 2 + 1));
            m.wiring.insert((a, la), (b, lb));
            m.wiring.insert((b, lb), (a, la));
            for (x, lx, y) in [(a, la, b), (b, lb, a)] {
                let peer = m.ids[y];
                let out = m.nodes[x].handle(t(1), Input::LinkUp { link: lx, peer });
                m.absorb(x, out);
            }
        }
        m
    }

    fn absorb(&mut self, from: usize, out: Vec<Output>) {
        let notes = self.nodes[from].take_mesh_notes();
        self.notes[from].extend(notes);
        for o in out {
            match o {
                Output::Send { link, data } => {
                    let (to, to_link) = self.wiring[&(from, link)];
                    if self.paused.contains(&(from.min(to), from.max(to))) {
                        self.parked.push((from, to, to_link, data));
                    } else if !self.blocked.contains(&(from.min(to), from.max(to))) {
                        let data = if self.deaf.contains(&to) {
                            without_events(data)
                        } else {
                            data
                        };
                        if !data.is_empty() {
                            self.queue.push_back((to, to_link, data));
                        }
                    }
                }
                Output::Close { link, reason } => {
                    assert!(self.allow_close, "node {from} closed {link:?}: {reason}");
                    // The other end sees the connection drop.
                    if let Some((to, to_link)) = self.wiring.remove(&(from, link)) {
                        self.wiring.remove(&(to, to_link));
                        self.queue.retain(|(x, l, _)| (*x, *l) != (to, to_link));
                        let out = self.nodes[to]
                            .handle(t(self.now_ms), Input::LinkDown { link: to_link });
                        self.absorb(to, out);
                    }
                    self.closed.push((from, link, reason));
                }
                Output::Confirmed { request, seq, .. } => {
                    self.finals[from].push((true, request, seq));
                }
                Output::ConfirmTimeout { request, seq, .. } => {
                    self.finals[from].push((false, request, seq));
                }
                Output::Deliver { message, .. } => self.delivered[from].push(message),
                Output::HeldMessagesDropped { .. } => self.held_dropped[from].push(o),
                Output::NetworkChanged { config } => self.net_changes[from].push(config),
                Output::Query { .. }
                | Output::QueryReply { .. }
                | Output::QueryTimeout { .. }
                | Output::Dial { .. }
                | Output::ProbeDial { .. } => self.queries[from].push(o),
                _ => {}
            }
        }
    }

    fn run(&mut self) {
        while let Some((to, link, data)) = self.queue.pop_front() {
            // Frames in the version the link negotiated (their version byte); preambles are not counted.
            let mut dec = FrameDecoder::new();
            if Preamble::parse(&data).is_none() {
                dec = FrameDecoder::at(crate::frame::ProtocolVersion(u16::from(data[4])));
                dec.push(&data);
            }
            while let Some(f) = dec.next_frame().expect("valid frame") {
                *self.kinds_in[to].entry(f.kind()).or_default() += 1;
                match f {
                    Frame::Event(e) => {
                        *self.received[to].entry((e.origin, e.seq)).or_default() += 1;
                    }
                    Frame::Ack(a) => *self.acks[to].entry((a.origin, a.seq)).or_default() += 1,
                    _ => {}
                }
            }
            let out = self.nodes[to].handle(t(self.now_ms), Input::Bytes { link, data });
            self.absorb(to, out);
        }
        for n in &self.nodes {
            assert_summary_matches_snapshot(n);
        }
    }

    fn inject(&mut self, at: usize, req: u64, value: u64) -> Vec<Output> {
        let out = inject(&mut self.nodes[at], req, InjectOp::Probe { value });
        self.absorb(at, out.clone());
        out
    }
}

#[test]
fn two_nodes_exchange_hello_then_probe() {
    let mut m = Mesh::new(2, &[(0, 1)]);
    m.run();
    for (i, n) in m.nodes.iter().enumerate() {
        let snap = n.snapshot();
        assert_eq!(snap.links.len(), 1);
        assert!(snap.links[0].established, "node {i}");
        assert_eq!(
            snap.links[0].peer_incarnation,
            Some(Incarnation(102 - i as u64))
        );
    }
    let out = m.inject(0, 1, 42);
    assert!(!out.iter().any(|o| matches!(o, Output::Confirmed { .. })));
    m.run();
    // Confirmed once hub2's ack is back.
    assert_eq!(m.finals[0], vec![(true, Some(RequestId(1)), 1)]);
    for n in &m.nodes {
        let snap = n.snapshot();
        assert!(snap.state.probes.contains(&(origin(1), 42)));
        assert_eq!(snap.seq_vector.get(&origin(1)), Some(&1));
    }
    assert_eq!(m.received[1].get(&(origin(1), 1)), Some(&1));
    // And back the other way; the peer does not echo the event to its origin.
    m.inject(1, 1, 43);
    m.run();
    assert!(
        m.nodes[0]
            .snapshot()
            .state
            .probes
            .contains(&(origin(2), 43))
    );
    assert_eq!(m.nodes[0].snapshot().state, m.nodes[1].snapshot().state);
    assert_eq!(m.received[0].get(&(origin(1), 1)), None);
}

#[test]
fn three_node_triangle_probe_reaches_all_exactly_once() {
    let mut m = Mesh::new(3, &[(0, 1), (1, 2), (0, 2)]);
    m.run();
    m.inject(0, 1, 5);
    m.inject(1, 1, 6);
    m.inject(2, 1, 7);
    m.run();
    let state = m.nodes[0].snapshot().state;
    assert_eq!(state.probes.len(), 3);
    for (i, n) in m.nodes.iter().enumerate() {
        let snap = n.snapshot();
        assert_eq!(snap.state, state, "node {i}");
        // Own event plus two foreign ones, each stored exactly once.
        assert_eq!(snap.log_len, 3, "node {i}");
        // Each foreign event arrives directly and via the third node; the second is dropped.
        assert_eq!(snap.counters.duplicates_dropped, 2, "node {i}");
        assert_eq!(m.received[i].len(), 2, "node {i}");
        assert!(m.received[i].values().all(|&c| c == 2), "node {i}");
    }
}

#[test]
fn line_topology_forwards_across_middle() {
    // hub1 - hub2 - hub3: hub3 learns hub1's probe only through hub2's forward.
    let mut m = Mesh::new(3, &[(0, 1), (1, 2)]);
    m.run();
    m.inject(0, 1, 5);
    m.run();
    assert!(m.nodes[2].snapshot().state.probes.contains(&(origin(1), 5)));
    assert_eq!(m.received[2].get(&(origin(1), 1)), Some(&1));
    assert_eq!(m.received[0].get(&(origin(1), 1)), None, "not echoed back");
}

/// `probe_event(s, seq, value)` with the stamp's `(wall_ms, counter)` replaced.
fn stamped(s: u32, seq: u64, value: u64, wall_ms: u64, counter: u32) -> Event {
    let mut ev = probe_event(s, seq, value);
    ev.stamp.wall_ms = wall_ms;
    ev.stamp.counter = counter;
    ev
}

#[test]
fn max_stamp_event_is_rejected_and_clock_stays_sane() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let first = created_event(&inject(&mut n, 1, InjectOp::Probe { value: 1 }));
    let bad = stamped(2, 1, 5, u64::MAX, u32::MAX);
    let out = n.handle(t(10), bytes(1, &Frame::Event(bad)));
    assert_eq!(
        out,
        vec![Output::Close {
            link: LinkId(1),
            reason: "stamp too far in future".into(),
        }]
    );
    let snap = n.snapshot();
    assert!(!snap.state.probes.contains(&(origin(2), 5)));
    assert_eq!(snap.seq_vector.get(&origin(2)), None);
    assert_eq!(snap.links.len(), 1);
    let next = created_event(&inject(&mut n, 2, InjectOp::Probe { value: 2 }));
    assert!(next.stamp > first.stamp);
    assert_eq!((next.stamp.wall_ms, next.stamp.counter), (T0 + 10, 1));
}

#[test]
fn stamp_exactly_at_future_bound_is_accepted() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let bound = t(10).wall_ms + MAX_FUTURE_SKEW_MS;
    let out = n.handle(t(10), bytes(1, &Frame::Event(stamped(2, 1, 5, bound, 7))));
    assert_eq!(closes(&out), vec![]);
    assert!(n.snapshot().state.probes.contains(&(origin(2), 5)));
    // The accepted stamp is observed.
    let ev = created_event(&inject(&mut n, 1, InjectOp::Probe { value: 1 }));
    assert_eq!((ev.stamp.wall_ms, ev.stamp.counter), (bound, 8));
}

#[test]
fn stamp_one_ms_over_future_bound_is_rejected() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let over = t(10).wall_ms + MAX_FUTURE_SKEW_MS + 1;
    let out = n.handle(t(10), bytes(1, &Frame::Event(stamped(2, 1, 5, over, 0))));
    assert_eq!(
        closes(&out),
        vec![(LinkId(1), "stamp too far in future".into())]
    );
    assert!(n.snapshot().state.probes.is_empty());
    // Not observed: the next own stamp follows the local wall clock.
    let ev = created_event(&inject(&mut n, 1, InjectOp::Probe { value: 1 }));
    assert_eq!((ev.stamp.wall_ms, ev.stamp.counter), (T0 + 10, 0));
}

#[test]
fn event_from_non_member_origin_closes_link() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let out = n.handle(t(10), bytes(1, &Frame::Event(probe_event(9, 1, 5))));
    assert_eq!(
        out,
        vec![Output::Close {
            link: LinkId(1),
            reason: "unknown origin".into(),
        }]
    );
    assert!(n.snapshot().state.probes.is_empty());
    assert_eq!(n.snapshot().log_len, 0);
}

#[test]
fn stamp_origin_mismatch_closes_link() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    // Stamp from a different server than the event origin.
    let mut ev = probe_event(2, 1, 5);
    ev.stamp.server = ServerId(3);
    // Stamp from a different incarnation of the same server.
    let mut ev2 = probe_event(3, 1, 6);
    ev2.stamp.incarnation = Incarnation(1);
    for (link, ev) in [(1, ev), (2, ev2)] {
        let out = n.handle(t(10), bytes(link, &Frame::Event(ev)));
        assert_eq!(
            out,
            vec![Output::Close {
                link: LinkId(link),
                reason: "stamp origin mismatch".into(),
            }]
        );
    }
    assert!(n.snapshot().state.probes.is_empty());
    assert!(n.snapshot().links.is_empty());
}

#[test]
fn forged_own_origin_event_is_dropped_and_counted() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    inject(&mut n, 1, InjectOp::Probe { value: 1 });
    // seq 2 claims our origin, but we created only seq 1.
    let forged = probe_event(1, 2, 66);
    assert_eq!(n.handle(t(11), bytes(1, &Frame::Event(forged))), vec![]);
    let snap = n.snapshot();
    assert!(!snap.state.probes.contains(&(origin(1), 66)));
    assert_eq!(snap.seq_vector.get(&origin(1)), Some(&1));
    assert_eq!(snap.log_len, 1);
    assert_eq!(snap.counters.duplicates_dropped, 0);
    assert_eq!(n.counters.forged_own_dropped, 1);
    // The link stays up; the real next own event still gets seq 2 and is stored.
    assert_eq!(snap.links.len(), 2);
    let ev = created_event(&inject(&mut n, 2, InjectOp::Probe { value: 2 }));
    assert_eq!(ev.seq, 2);
    assert!(n.snapshot().state.probes.contains(&(origin(1), 2)));
}

#[test]
fn previous_incarnation_of_own_server_is_not_forged() {
    // Same server, older incarnation: a member origin that is not ours.
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    let mut ev = probe_event(1, 1, 5);
    ev.origin.incarnation = Incarnation(1);
    ev.stamp.incarnation = Incarnation(1);
    let out = n.handle(t(10), bytes(1, &Frame::Event(ev.clone())));
    assert_eq!(closes(&out), vec![]);
    assert!(n.snapshot().state.probes.contains(&(ev.origin, 5)));
    assert_eq!(n.counters.forged_own_dropped, 0);
}

#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "LinkUp reuses")]
fn link_up_reusing_link_id_panics_in_debug() {
    let mut n = node(1, 3);
    establish(&mut n, 1, 2);
    n.up_with_preamble(t(2), LinkId(1), ServerId(3));
}

/// `node` with its config edited by `edit`, started at genesis (Ready).
fn node_with(id: u32, members: u32, edit: impl FnOnce(&mut NodeConfig)) -> Node {
    let mut cfg = NodeConfig::with_defaults(&format!("hub{id}"), ServerId(id), network(members));
    edit(&mut cfg);
    genesis(Node::new(cfg, Incarnation(100 + u64::from(id)), t(0)).0)
}
fn replay_requests(out: &[Output]) -> Vec<(LinkId, ReplayRequest)> {
    sent_frames(out)
        .into_iter()
        .flat_map(|(link, frames)| {
            frames.into_iter().filter_map(move |f| match f {
                Frame::ReplayRequest(r) => Some((link, r)),
                _ => None,
            })
        })
        .collect()
}
/// Event frames sent, as `(origin, seq)`, by link; links without events are left out.
fn forwarded(out: &[Output]) -> BTreeMap<LinkId, Vec<(OriginId, u64)>> {
    let mut by_link: BTreeMap<LinkId, Vec<(OriginId, u64)>> = BTreeMap::new();
    for (link, frames) in sent_frames(out) {
        for f in frames {
            if let Frame::Event(e) = f {
                by_link.entry(link).or_default().push((e.origin, e.seq));
            }
        }
    }
    by_link
}
fn gap_timers(out: &[Output]) -> Vec<(OriginId, u64)> {
    out.iter()
        .filter_map(|o| match o {
            Output::SetTimer {
                timer: TimerId::GapRetry { origin },
                at_mono_ns,
            } => Some((*origin, *at_mono_ns)),
            _ => None,
        })
        .collect()
}
fn gap_retry(n: &mut Node, ms: u64, s: u32) -> Vec<Output> {
    n.handle(
        t(ms),
        Input::TimerFired {
            timer: TimerId::GapRetry { origin: origin(s) },
        },
    )
}
fn rr(s: u32, from_seq: u64, to_seq: u64) -> ReplayRequest {
    ReplayRequest {
        origin: origin(s),
        from_seq,
        to_seq,
    }
}
fn sid(n: u8) -> SessionId {
    SessionId((u128::from(n) << 64) | 0xabcd)
}
fn connect(s: u8, nick: &str) -> InjectOp {
    InjectOp::Connect {
        session: sid(s),
        nick: nick.into(),
        ident: format!("id{s}"),
        host: format!("h{s}.example"),
    }
}
impl Mesh {
    fn inject_op(&mut self, at: usize, req: u64, op: InjectOp, ms: u64) -> Vec<Output> {
        let out = self.nodes[at].handle(
            t(ms),
            Input::Inject {
                request: RequestId(req),
                op,
            },
        );
        self.absorb(at, out.clone());
        out
    }

    /// Like `run`, but frames sent by node `slow` are delivered only when nothing else is
    /// queued. Per-link FIFO holds: every link carries frames of one sender only.
    fn run_deferring(&mut self, slow: usize) {
        loop {
            let pick = self
                .queue
                .iter()
                .position(|(to, link, _)| self.wiring[&(*to, *link)].0 != slow)
                .or((!self.queue.is_empty()).then_some(0));
            let Some(i) = pick else { break };
            let (to, link, data) = self.queue.remove(i).expect("index in range");
            let out = self.nodes[to].handle(t(50), Input::Bytes { link, data });
            self.absorb(to, out);
        }
    }

    fn assert_converged(&self) {
        let first = self.nodes[0].snapshot();
        for (i, n) in self.nodes.iter().enumerate() {
            let snap = n.snapshot();
            assert_eq!(snap.state, first.state, "node {i}");
            assert_eq!(snap.state_hash, first.state_hash, "node {i}");
            assert_eq!(snap.seq_vector, first.seq_vector, "node {i}");
        }
    }
}
const MS: u64 = 1_000_000;
fn tick(n: &mut Node, ms: u64) -> Vec<Output> {
    n.handle(
        t(ms),
        Input::TimerFired {
            timer: TimerId::Beacon,
        },
    )
}
fn beacon_timers(out: &[Output]) -> Vec<u64> {
    out.iter()
        .filter_map(|o| match o {
            Output::SetTimer {
                timer: TimerId::Beacon,
                at_mono_ns,
            } => Some(*at_mono_ns),
            _ => None,
        })
        .collect()
}
/// Beacons carried by Send outputs, grouped by link.
fn sent_beacons(out: &[Output]) -> BTreeMap<LinkId, Vec<Beacon>> {
    sent_frames(out)
        .into_iter()
        .filter_map(|(link, frames)| {
            let beacons: Vec<Beacon> = frames
                .into_iter()
                .filter_map(|f| match f {
                    Frame::Digest(d) => Some(d.entries.into_iter().map(|e| e.beacon)),
                    _ => None,
                })
                .flatten()
                .collect();
            (!beacons.is_empty()).then_some((link, beacons))
        })
        .collect()
}
fn stamp_of(s: u32, wall_ms: u64, counter: u32) -> Stamp {
    Stamp {
        wall_ms,
        counter,
        server: ServerId(s),
        incarnation: Incarnation(100 + u64::from(s)),
    }
}
/// A beacon from hub`s`'s current origin.
fn peer_beacon(s: u32, beacon_no: u64, last_seq: u64) -> Beacon {
    let hlc = stamp_of(s, T0 + 5, u32::try_from(beacon_no).expect("small"));
    Beacon {
        origin: origin(s),
        beacon_no,
        last_seq,
        hlc,
        frontier: hlc,
        max_rules_version: 2,
        view: BTreeMap::new(),
        branch: None,
        offer: None,
        held: Vec::new(),
    }
}
fn reachable(n: &Node) -> Vec<u32> {
    n.snapshot().reachable.iter().map(|s| s.0).collect()
}
impl Mesh {
    /// Fires every node's beacon timer at `ms`, then delivers until quiet.
    fn tick_all(&mut self, ms: u64) {
        self.now_ms = ms;
        for i in 0..self.nodes.len() {
            let out = tick(&mut self.nodes[i], ms);
            self.absorb(i, out);
        }
        self.run();
    }

    fn reachable(&self, i: usize) -> Vec<u32> {
        reachable(&self.nodes[i])
    }

    /// What is sent between nodes `a` and `b` arrives again (the link stayed up; what was sent meanwhile is lost).
    fn unblock(&mut self, a: usize, b: usize) {
        self.blocked.remove(&(a.min(b), a.max(b)));
    }

    fn block(&mut self, a: usize, b: usize) {
        self.blocked.insert((a.min(b), a.max(b)));
    }

    /// The link between nodes `a` and `b` lags: what is sent on it arrives only at `resume`, while it stays up.
    fn pause(&mut self, a: usize, b: usize) {
        self.paused.insert((a.min(b), a.max(b)));
    }

    /// The lag between nodes `a` and `b` ends: what was sent meanwhile is delivered, in order.
    fn resume(&mut self, a: usize, b: usize) {
        let key = (a.min(b), a.max(b));
        self.paused.remove(&key);
        let (due, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.parked)
            .into_iter()
            .partition(|(from, to, _, _)| ((*from).min(*to), (*from).max(*to)) == key);
        self.parked = kept;
        for (_, to, link, data) in due {
            self.queue.push_back((to, link, data));
        }
        self.run();
    }
}
/// LinkUp to `peer` on `link`, then the peer's Hello carrying `seq_vector`; returns the Hello's
/// outputs (the replay).
fn establish_with(
    n: &mut Node,
    link: u64,
    peer: u32,
    seq_vector: BTreeMap<OriginId, u64>,
) -> Vec<Output> {
    n.up_with_preamble(t(30), LinkId(link), ServerId(peer));
    let hello = Hello {
        seq_vector,
        ..peer_hello(peer)
    };
    n.handle(t(30), bytes(link, &Frame::Hello(hello)))
}
fn ids(s: u32, seqs: impl IntoIterator<Item = u64>) -> Vec<(OriginId, u64)> {
    seqs.into_iter().map(|q| (origin(s), q)).collect()
}
impl Mesh {
    /// Takes the link between nodes `a` and `b` down on both sides and drops its in-flight
    /// frames.
    fn disconnect(&mut self, a: usize, b: usize) {
        let ends: Vec<(usize, LinkId)> = self
            .wiring
            .iter()
            .filter(|&(&(x, _), &(y, _))| (x, y) == (a, b) || (x, y) == (b, a))
            .map(|(&end, _)| end)
            .collect();
        assert!(!ends.is_empty(), "no link {a}-{b}");
        for (x, link) in ends {
            self.wiring.remove(&(x, link));
            self.queue.retain(|(to, l, _)| (*to, *l) != (x, link));
            let out = self.nodes[x].handle(t(self.now_ms), Input::LinkDown { link });
            self.absorb(x, out);
        }
    }

    /// Brings a fresh link (new `LinkId`s) up between nodes `a` and `b`; `run` delivers the
    /// Hellos and the replay.
    fn connect(&mut self, a: usize, b: usize) {
        let (la, lb) = (LinkId(self.next_link), LinkId(self.next_link + 1));
        self.next_link += 2;
        self.wiring.insert((a, la), (b, lb));
        self.wiring.insert((b, lb), (a, la));
        for (x, lx, y) in [(a, la, b), (b, lb, a)] {
            let peer = self.ids[y];
            let out = self.nodes[x].handle(t(self.now_ms), Input::LinkUp { link: lx, peer });
            self.absorb(x, out);
        }
    }

    /// Per node, the events received since `before` (a clone of `received`) with how often
    /// each arrived since.
    fn received_since(
        &self,
        before: &[BTreeMap<(OriginId, u64), u32>],
    ) -> Vec<BTreeMap<(OriginId, u64), u32>> {
        self.received
            .iter()
            .zip(before)
            .map(|(now, then)| {
                now.iter()
                    .filter_map(|(id, &c)| {
                        let d = c - then.get(id).copied().unwrap_or(0);
                        (d > 0).then_some((*id, d))
                    })
                    .collect()
            })
            .collect()
    }

    /// Every event node `i` holds contiguously (from its seq vector).
    fn held(&self, i: usize) -> BTreeSet<(OriginId, u64)> {
        self.nodes[i]
            .snapshot()
            .seq_vector
            .iter()
            .flat_map(|(&o, &top)| (1..=top).map(move |s| (o, s)))
            .collect()
    }
}
/// Ack frames sent, as `(link, origin, seq)`, grouped by link (ascending), in send order.
fn acks_sent(out: &[Output]) -> Vec<(LinkId, OriginId, u64)> {
    sent_frames(out)
        .into_iter()
        .flat_map(|(link, frames)| {
            frames.into_iter().filter_map(move |f| match f {
                Frame::Ack(a) => Some((link, a.origin, a.seq)),
                _ => None,
            })
        })
        .collect()
}
/// `Confirmed` / `ConfirmTimeout` outputs as `(confirmed, request, origin, seq)`.
fn finals(out: &[Output]) -> Vec<(bool, Option<RequestId>, OriginId, u64)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Confirmed {
                request,
                origin,
                seq,
            } => Some((true, *request, *origin, *seq)),
            Output::ConfirmTimeout {
                request,
                origin,
                seq,
            } => Some((false, *request, *origin, *seq)),
            _ => None,
        })
        .collect()
}
fn ack_frame(s: u32, seq: u64) -> Frame {
    Frame::Ack(Ack {
        origin: origin(s),
        seq,
    })
}
/// Every Send in `out` as Bytes on `link` (the other end of a two-node wire).
fn deliver_on(out: &[Output], link: u64) -> Vec<Input> {
    out.iter()
        .filter_map(|o| match o {
            Output::Send { data, .. } => Some(Input::Bytes {
                link: LinkId(link),
                data: data.clone(),
            }),
            _ => None,
        })
        .collect()
}
/// hub`s`'s event `seq` stamped at `T0 + ms`.
fn event_at(s: u32, seq: u64, ms: u64) -> Event {
    stamped(s, seq, seq, T0 + ms, 0)
}
/// A beacon from hub`s` with explicit stamps (ms after T0).
fn beacon_at(s: u32, beacon_no: u64, last_seq: u64, hlc_ms: u64, frontier_ms: u64) -> Beacon {
    Beacon {
        origin: origin(s),
        beacon_no,
        last_seq,
        hlc: stamp_of(s, T0 + hlc_ms, 0),
        frontier: stamp_of(s, T0 + frontier_ms, 0),
        max_rules_version: 2,
        view: BTreeMap::new(),
        branch: None,
        offer: None,
        held: Vec::new(),
    }
}
fn exclude_event(by: u32, seq: u64, ms: u64, target: OriginId, cutoff_seq: u64) -> Event {
    Event {
        payload: Payload::Exclude {
            origin: target,
            cutoff_seq,
            votes: 2,
            lowest_hub: ServerId(1),
        },
        ..event_at(by, seq, ms)
    }
}
/// `(target, cutoff_seq)` of every Exclude this node created.
fn excludes_created(n: &Node) -> Vec<(OriginId, u64)> {
    n.own
        .created
        .iter()
        .filter_map(|e| match e.payload {
            Payload::Exclude {
                origin, cutoff_seq, ..
            } => Some((origin, cutoff_seq)),
            _ => None,
        })
        .collect()
}
/// Feeds `origin(s)`'s events `1..` stamped at the given ms to `node` on `link`.
fn feed_at(node: &mut Node, link: u64, s: u32, ms: &[u64]) {
    for (i, &at) in ms.iter().enumerate() {
        let e = event_at(s, i as u64 + 1, at);
        node.handle(t(at), bytes(link, &Frame::Event(e)));
    }
}

mod delivery;

mod inject;

mod convergence;

mod liveness;

mod replay;

mod acks;

mod watermark;

mod checkpoint;

mod messages;

mod batched_messages;

mod hydra;

mod resume;

mod network;

mod parity;

mod wall_messages;

mod query;

mod link_ctl;

mod link_reports;

mod protocol;

mod renegotiation;

mod versions;

mod msg_positions;

mod rebase;

mod restart;

mod rules;

mod split;

mod soft_split;

mod link_stages;

mod stage2;

mod p10;

mod summary_cost;

/// H1 (a): receivers refuse an origin whose incarnation is above its stamp, so a node's own
/// stamps never go below its incarnation, even with a wall clock behind its start time.
#[test]
fn own_stamps_are_never_below_the_incarnation() {
    let cfg = NodeConfig::with_defaults("hub1", ServerId(1), network(2));
    let mut n = genesis(Node::new(cfg, Incarnation(T0 + 10_000), t(0)).0);
    let e = created_event(&inject(&mut n, 1, InjectOp::Probe { value: 1 }));
    assert!(e.stamp.wall_ms >= T0 + 10_000, "{:?}", e.stamp);
}
