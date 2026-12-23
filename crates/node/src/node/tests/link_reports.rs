//! Link reports: each server's account of its link neighbours, in its topology, reaches every other server through
//! the beacon digests, so one server's summary explains every link, whatever protocol each link speaks.

use super::*;
use crate::frame::{DialStep, HoldReport, ProtocolVersion};
use crate::io::HoldCause;
use crate::summary::{SummaryLinkReport, SummaryMeshServer, summarize};

/// A build that also speaks the test-only protocol after the current one.
const NEXT: ProtocolRange = ProtocolRange {
    min: ProtocolVersion::V1,
    max: ProtocolVersion::TEST_NEXT,
};

/// `n` fully configured members, the nodes in `next` speaking the test protocol too, linked along `edges`, then
/// ticked to 3 s.
fn mesh(n: u32, next: &[usize], edges: &[(usize, usize)]) -> Mesh {
    let mut m = Mesh::new(n, &[]);
    for &i in next {
        m.nodes[i].set_protocols(NEXT);
    }
    for &(a, b) in edges {
        m.connect(a, b);
    }
    m.run();
    tick_to(&mut m, 500, 3_000);
    m.allow_close = true;
    m
}

/// Ticks every node every 500 ms from `from` to `to`.
fn tick_to(m: &mut Mesh, from: u64, to: u64) {
    let mut ms = from;
    while ms <= to {
        m.tick_all(ms);
        ms += 500;
    }
}

fn input_at(m: &mut Mesh, at: usize, input: Input) {
    let out = m.nodes[at].handle(t(m.now_ms), input);
    m.absorb(at, out);
    m.run();
}

/// How node `at` sees server `id` in its summary's mesh section.
fn seen(m: &Mesh, at: usize, id: u32) -> SummaryMeshServer {
    summarize(&m.nodes[at].snapshot())
        .mesh
        .into_iter()
        .find(|s| s.id == ServerId(id))
        .expect("in the mesh section")
}

fn report(s: &SummaryMeshServer, peer: u32) -> SummaryLinkReport {
    s.link_reports
        .as_ref()
        .and_then(|r| r.iter().find(|r| r.peer == ServerId(peer)).cloned())
        .unwrap_or_else(|| panic!("no report on {peer} in {s:?}"))
}

fn link_protocols(n: &Node) -> Vec<(u32, Option<u16>)> {
    n.snapshot()
        .links
        .iter()
        .map(|l| (l.peer.0, l.protocol))
        .collect()
}

/// hub3's operator `SQUIT` of hub2 and its failing dials of hub4 show in hub1's summary, with times on hub3's
/// clock: hub1 hears hub3 directly and through nobody else.
#[test]
fn a_remote_squit_and_failing_dials_reach_the_hubs_summary() {
    // hub4 is configured but never linked.
    let mut m = mesh(4, &[], &[(0, 1), (0, 2), (1, 2)]);
    m.now_ms = 3_100;
    input_at(
        &mut m,
        2,
        Input::LinkDrop {
            request: RequestId(1),
            peer: ServerId(2),
            hold_ms: 60_000,
        },
    );
    for _ in 0..3 {
        input_at(
            &mut m,
            2,
            Input::DialFailed {
                peer: ServerId(4),
                step: DialStep::Connect,
                error: "Connection refused".into(),
            },
        );
    }
    tick_to(&mut m, 3_500, 5_000);
    let hub3 = seen(&m, 0, 3);
    let squit = report(&hub3, 2);
    assert_eq!(
        squit.hold,
        Some(HoldReport {
            cause: HoldCause::Operator,
            until_ms: T0 + 3_100 + 60_000,
        })
    );
    assert_eq!(squit.since_ms, Some(T0 + 3_100), "down since the SQUIT");
    assert_eq!(squit.dial, None);
    let dial = report(&hub3, 4).dial.expect("failing dials");
    assert_eq!(
        (dial.step, dial.error.as_str(), dial.failures),
        (DialStep::Connect, "Connection refused", 3)
    );
    assert_eq!(dial.failing_since_ms, T0 + 3_100);
    assert_eq!(report(&hub3, 4).since_ms, None, "never linked");
    // The link to hub1 is up, since its Hello.
    let up = report(&hub3, 1);
    assert!(up.since_ms.is_some_and(|s| s <= T0 + 100), "{up:?}");
    assert_eq!((up.hold, up.dial), (None, None));
    // hub2's side of the dropped link: down since then, nothing held.
    let hub2 = seen(&m, 0, 2);
    assert_eq!(report(&hub2, 3).since_ms, Some(T0 + 3_100));
    assert_eq!(report(&hub2, 3).hold, None);
    // hub1's own links carry their establishment time.
    let own = summarize(&m.nodes[0].snapshot());
    assert!(
        own.links
            .iter()
            .all(|l| l.established_ms.is_some_and(|s| s <= T0 + 100)),
        "{:?}",
        own.links
    );
    // A dial that succeeds (or is no longer made) is forgotten.
    input_at(&mut m, 2, Input::DialCleared { peer: ServerId(4) });
    tick_to(&mut m, 5_500, 6_000);
    assert_eq!(report(&seen(&m, 0, 3), 4).dial, None);
}

/// A dial's failure count moving alone is published at most every `REPORT_REFRESH_MS`: the reports do not resend the
/// topology on every redial.
#[test]
fn a_redialled_peer_does_not_resend_the_topology_every_tick() {
    let mut m = mesh(4, &[], &[(0, 1), (0, 2), (1, 2)]);
    let fail = Input::DialFailed {
        peer: ServerId(4),
        step: DialStep::Handshake,
        error: "timed out".into(),
    };
    input_at(&mut m, 2, fail.clone());
    tick_to(&mut m, 3_500, 4_000);
    let failures = |m: &Mesh| report(&seen(m, 0, 3), 4).dial.map(|d| d.failures);
    assert_eq!(failures(&m), Some(1));
    for ms in (4_500..=10_000).step_by(500) {
        input_at(&mut m, 2, fail.clone());
        m.tick_all(ms);
    }
    assert_eq!(failures(&m), Some(1), "not yet refreshed");
    tick_to(&mut m, 10_500, 4_000 + crate::mesh::REPORT_REFRESH_MS + 500);
    assert_eq!(failures(&m), Some(13), "refreshed");
}

/// A mixed mesh during a rolling upgrade: hub1 and hub2 run a build of the next protocol and link at it, hub3 links
/// with both at this build's. Nothing closes, and every server's reports reach every other one over either protocol.
#[test]
fn a_mixed_mesh_carries_reports_over_every_link() {
    let mut m = mesh(3, &[0, 1], &[(0, 1), (0, 2), (1, 2)]);
    input_at(
        &mut m,
        1,
        Input::DialFailed {
            peer: ServerId(3),
            step: DialStep::Identify,
            error: "dialled hub3 but the peer is hub9".into(),
        },
    );
    tick_to(&mut m, 3_500, 6_000);
    assert!(m.closed.is_empty(), "{:?}", m.closed);
    let (cur, next) = (
        Some(ProtocolVersion::CURRENT.0),
        Some(ProtocolVersion::TEST_NEXT.0),
    );
    assert_eq!(link_protocols(&m.nodes[0]), [(2, next), (3, cur)]);
    assert_eq!(link_protocols(&m.nodes[2]), [(1, cur), (2, cur)]);
    for (at, of) in [(0, 2), (0, 3), (2, 1), (2, 2)] {
        let s = seen(&m, at, of);
        assert!(s.links.as_ref().is_some_and(|l| l.len() == 2), "{s:?}");
        assert!(s.link_reports.is_some(), "{at} sees {of}: {s:?}");
    }
    assert_eq!(
        report(&seen(&m, 2, 2), 3).dial.map(|d| d.step),
        Some(DialStep::Identify),
        "over this build's protocol"
    );
    for n in &m.nodes {
        assert_eq!(reachable(n), vec![1, 2, 3]);
    }
}
