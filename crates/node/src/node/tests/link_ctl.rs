//! `CONNECT` and `SQUIT` in the node: `Input::LinkDial` and `Input::LinkDrop` on configured links only,
//! the hold-down, and no membership change.

use super::*;
use crate::io::MAX_LINK_HOLD_MS;

/// hub1 - hub2 - hub3 as configured links (hub1 and hub3 are no link neighbours), wired the same.
fn line_network() -> NetworkConfig {
    let mut net = network(3);
    net.links.retain(|l| !(l.a == "hub1" && l.b == "hub3"));
    net
}

/// The line, ticked to 3 s.
fn line() -> Mesh {
    let mut m = Mesh::with_network(&line_network(), &[(0, 1), (1, 2)], |_| {});
    m.run();
    let mut ms = 500;
    while ms <= 3_000 {
        m.tick_all(ms);
        ms += 500;
    }
    m.allow_close = true;
    m
}

fn dial(request: u64, peer: u32) -> Input {
    Input::LinkDial {
        request: RequestId(request),
        peer: ServerId(peer),
    }
}

fn drop_link(request: u64, peer: u32, hold_ms: u64) -> Input {
    Input::LinkDrop {
        request: RequestId(request),
        peer: ServerId(peer),
        hold_ms,
    }
}

fn input_at(m: &mut Mesh, at: usize, input: Input) -> Vec<Output> {
    let out = m.nodes[at].handle(t(m.now_ms), input);
    m.absorb(at, out.clone());
    m.run();
    out
}

fn refused(out: &[Output]) -> Option<String> {
    out.iter().find_map(|o| match o {
        Output::Refused { reason, .. } => Some(reason.clone()),
        _ => None,
    })
}

/// A `LinkUp` from `peer` at node `at` only, as a redial reaches it; true if the node closed it at once as held
/// down (its only output).
fn held_down(m: &mut Mesh, at: usize, peer: u32) -> bool {
    let link = LinkId(m.next_link);
    m.next_link += 2;
    let out = m.nodes[at].up_with_preamble(t(m.now_ms), link, ServerId(peer));
    out == vec![Output::Close {
        link,
        reason: "held down".into(),
    }]
}

fn linked(m: &Mesh, i: usize) -> Vec<u32> {
    m.nodes[i].linked_peers().iter().map(|s| s.0).collect()
}

#[test]
fn only_configured_links_may_be_dialled_or_dropped() {
    let mut m = line();
    for peer in [3, 1, 9] {
        for input in [dial(1, peer), drop_link(2, peer, 1_000)] {
            let out = input_at(&mut m, 0, input.clone());
            assert_eq!(
                refused(&out).as_deref(),
                Some("not a configured link"),
                "{input:?}"
            );
        }
    }
    let out = input_at(&mut m, 0, dial(3, 2));
    assert_eq!(refused(&out).as_deref(), Some("already linked"));
}

/// SQUIT: the direct link closes and is held down; the peer's reconnects are refused until the hold passes, and the
/// membership never changes (hub2 stays a member, hub3 still hears hub1 once the link is back).
#[test]
fn drop_closes_the_link_and_holds_it_down() {
    let mut m = line();
    let members_before = m.nodes[0].state().network.clone();
    let out = input_at(&mut m, 0, drop_link(1, 2, 5_000));
    assert_eq!(refused(&out), None);
    assert!(out.iter().any(|o| matches!(o, Output::Close { reason, .. }
        if reason == "link dropped by operator")));
    assert!(linked(&m, 0).is_empty());
    assert_eq!(linked(&m, 1), vec![3]);
    // The snapshot reports the hold and how long it still lasts.
    assert_eq!(
        m.nodes[0].snapshot().link_holds,
        vec![crate::io::LinkHold {
            peer: ServerId(2),
            cause: crate::io::HoldCause::Operator,
            remaining_ms: 5_000,
        }]
    );
    assert!(m.nodes[1].snapshot().link_holds.is_empty());
    // Every redial is closed at once while held down.
    for (k, ms) in [(1, 3_000), (2, 7_999)] {
        m.now_ms = ms;
        assert!(held_down(&mut m, 0, 2), "at {ms} ms");
        assert_eq!(m.nodes[0].snapshot().counters.links_held_down, k);
    }
    assert!(linked(&m, 0).is_empty());
    // Past the hold the link comes back.
    m.now_ms = 3_000 + 5_000;
    m.connect(0, 1);
    m.run();
    assert_eq!(linked(&m, 0), vec![2]);
    assert_eq!(m.nodes[0].state().network, members_before);
    assert!(
        m.nodes
            .iter()
            .all(|n| n.state().network.as_ref().map(|c| c.members.len())
                == members_before.as_ref().map(|c| c.members.len()))
    );
    for n in &m.nodes {
        assert!(n.state().excluded.is_empty(), "no member excluded");
    }
}

/// CONNECT after SQUIT: the hold ends at once and the shell is asked to dial now, from either end (which end dials
/// is the shell's `[[peer]]` list; here hub1 redials).
#[test]
fn dial_ends_the_hold_down() {
    let mut m = line();
    input_at(&mut m, 0, drop_link(1, 2, MAX_LINK_HOLD_MS * 2));
    let out = input_at(&mut m, 0, dial(2, 2));
    assert_eq!(refused(&out), None);
    assert!(out.contains(&Output::Dial { peer: ServerId(2) }));
    assert!(m.nodes[0].snapshot().link_holds.is_empty());
    m.connect(0, 1);
    m.run();
    assert_eq!(linked(&m, 0), vec![2]);

    input_at(&mut m, 1, drop_link(3, 1, 60_000));
    assert!(linked(&m, 1).iter().all(|&p| p != 1));
    let out = input_at(&mut m, 1, dial(4, 1));
    assert_eq!(refused(&out), None);
    assert!(out.contains(&Output::Dial { peer: ServerId(1) }));
    m.connect(0, 1);
    m.run();
    assert_eq!(linked(&m, 1), vec![1, 3]);
}

#[test]
fn a_drop_without_hold_lets_the_link_back_at_once() {
    let mut m = line();
    input_at(&mut m, 0, drop_link(1, 2, 0));
    assert!(linked(&m, 0).is_empty());
    m.connect(0, 1);
    m.run();
    assert_eq!(linked(&m, 0), vec![2]);
}

#[test]
fn the_hold_is_capped() {
    let mut m = line();
    input_at(&mut m, 0, drop_link(1, 2, u64::MAX));
    m.now_ms = 3_000 + MAX_LINK_HOLD_MS - 1;
    assert!(held_down(&mut m, 0, 2));
    m.now_ms = 3_000 + MAX_LINK_HOLD_MS;
    m.connect(0, 1);
    m.run();
    assert_eq!(linked(&m, 0), vec![2]);
}
