//! Hydra in the node (hydra.md): inject ops and their validation, the generation stamped into session
//! events, `AttachId` allocation, and the node lease.

use ircu3_core::event::Payload;
use ircu3_core::ids::{AttachId, Generation};
use ircu3_core::netconfig;

use super::*;
use crate::frame::{BranchId, Digest, DigestEntry, EchoFrame, MeshReport, StateDigest};

const SECRET: [u8; 32] = [7; 32];
const TOKEN: [u8; 32] = [0x11; 32];
const IP: &str = "192.0.2.7";

/// Every node pins `SECRET`.
fn pinned(c: &mut NodeConfig) {
    c.admin_key = Some(netconfig::public_key(&SECRET));
}

/// hub1-hub3 fully meshed, Ready, and `network(3)` applied as signed config 1.
pub(super) fn configured_mesh() -> Mesh {
    let mut m = Mesh::new_with(3, &[(0, 1), (1, 2), (0, 2)], pinned);
    m.run();
    let mut ms = 500;
    while ms <= 3_000 {
        m.tick_all(ms);
        ms += 500;
    }
    let config = network(3).to_net_config(1, netconfig::public_key(&SECRET));
    let out = m.nodes[0].handle(
        t(3_100),
        Input::ProposeNetworkConfig {
            request: RequestId(900),
            signature: config.sign(&SECRET),
            config,
            expect_head: None,
        },
    );
    m.absorb(0, out);
    m.run();
    for (i, n) in m.nodes.iter().enumerate() {
        assert!(n.state().network.is_some(), "node {i}");
    }
    m
}

/// Injects `op` at node `at` and delivers everything; the node's outputs.
pub(super) fn hinject(m: &mut Mesh, at: usize, req: u64, op: InjectOp) -> Vec<Output> {
    let out = inject(&mut m.nodes[at], req, op);
    m.absorb(at, out.clone());
    m.run();
    out
}

pub(super) fn refused(out: &[Output]) -> Option<String> {
    out.iter().find_map(|o| match o {
        Output::Refused { reason, .. } => Some(reason.clone()),
        _ => None,
    })
}

pub(super) fn register(m: &mut Mesh, at: usize, s: u8, nick: &str, account: Option<&str>) {
    let out = hinject(
        m,
        at,
        u64::from(s),
        InjectOp::Register {
            session: sid(s),
            nick: nick.into(),
            ident: "i".into(),
            host: "h".into(),
            realname: "r".into(),
            account: account.map(Into::into),
            invisible: false,
        },
    );
    assert_eq!(refused(&out), None);
}

fn enable(s: u8) -> InjectOp {
    InjectOp::HydraEnable {
        session: sid(s),
        token_hash: TOKEN,
        ip: IP.into(),
    }
}

fn attach(s: u8) -> InjectOp {
    InjectOp::HydraAttach {
        session: sid(s),
        account: "acct".into(),
        ip: IP.into(),
    }
}

/// The `AttachId` of the `HydraAttach` the node created.
fn attach_id(out: &[Output]) -> AttachId {
    match &created_event(out).payload {
        Payload::HydraAttach { attach, .. } => *attach,
        other => panic!("expected HydraAttach, got {other:?}"),
    }
}

/// alice (sid 1, account `acct`) on hub1, a Hydra session with a standby on hub2 (returned), acked unless `!ack`.
fn session_with_standby(m: &mut Mesh, ack: bool) -> AttachId {
    register(m, 0, 1, "alice", Some("acct"));
    assert_eq!(refused(&hinject(m, 0, 10, enable(1))), None);
    let out = hinject(m, 1, 11, attach(1));
    let a = attach_id(&out);
    if ack {
        let out = hinject(
            m,
            0,
            12,
            InjectOp::HydraAck {
                session: sid(1),
                attach: a,
            },
        );
        assert_eq!(refused(&out), None);
    }
    a
}

/// Enable, attach, ack and promote through the nodes: every node applies the same session, and the promotion moves
/// the owner and the generation.
#[test]
fn enable_attach_ack_promote_flow() {
    let mut m = configured_mesh();
    register(&mut m, 0, 1, "alice", Some("acct"));
    let out = hinject(&mut m, 0, 10, enable(1));
    let e = created_event(&out);
    assert_eq!(e.session, Some((sid(1), Generation(0))));
    let primary = AttachId {
        origin: origin(1),
        n: e.seq,
    };
    let a = attach_id(&hinject(&mut m, 1, 11, attach(1)));
    assert_eq!(a.origin, origin(2), "the standby's own origin");
    hinject(
        &mut m,
        0,
        12,
        InjectOp::HydraAck {
            session: sid(1),
            attach: a,
        },
    );
    for n in &m.nodes {
        let h = n.state().users[&sid(1)].hydra.clone().expect("hydra");
        assert_eq!(h.primary, primary);
        assert!(h.standbys[&a].acked);
        assert_eq!(h.acked_servers, BTreeSet::from([ServerId(2)]));
    }
    let out = hinject(
        &mut m,
        0,
        13,
        InjectOp::HydraPromote {
            session: sid(1),
            to: a,
            keep_old: true,
        },
    );
    assert_eq!(refused(&out), None);
    let state = m.nodes[0].state().clone();
    for (i, n) in m.nodes.iter().enumerate() {
        assert_eq!(n.state(), &state, "node {i}");
    }
    let u = &state.users[&sid(1)];
    assert_eq!(u.owner, origin(2));
    assert_eq!(u.generation, Generation(1));
    let h = u.hydra.as_ref().expect("hydra");
    assert_eq!(h.primary, a);
    assert!(!h.standbys[&primary].acked, "the old primary, unacked");
}

/// The lease guards a session's commands as soon as any standby of it was ever acknowledged,
/// whatever this server hears; only a session no server ever acknowledged a standby of (nobody anywhere can be
/// promoted) or an unknown or ordinary session needs none.
#[test]
fn the_lease_is_needed_once_a_standby_was_ever_acknowledged() {
    let mut m = configured_mesh();
    assert!(!m.nodes[0].hydra_lease_needed(sid(1)), "unknown session");
    register(&mut m, 0, 1, "alice", Some("acct"));
    assert!(
        !m.nodes[0].hydra_lease_needed(sid(1)),
        "not a hydra session"
    );
    assert_eq!(refused(&hinject(&mut m, 0, 10, enable(1))), None);
    let a = attach_id(&hinject(&mut m, 1, 11, attach(1)));
    for n in &m.nodes {
        assert!(!n.hydra_lease_needed(sid(1)), "an unacked standby");
    }
    hinject(
        &mut m,
        0,
        12,
        InjectOp::HydraAck {
            session: sid(1),
            attach: a,
        },
    );
    for n in &m.nodes {
        assert!(n.hydra_lease_needed(sid(1)), "hub2 acknowledged");
    }
    // Detaching the standby keeps hub2 in `acked_servers` (monotone): still needed.
    hinject(
        &mut m,
        1,
        13,
        InjectOp::HydraDetach {
            session: sid(1),
            attach: a,
            reason: "bye".into(),
        },
    );
    assert!(
        m.nodes[0].state().users[&sid(1)]
            .hydra
            .as_ref()
            .is_some_and(|h| h.standbys.is_empty())
    );
    assert!(m.nodes[0].hydra_lease_needed(sid(1)));
}

/// Follow-up: every session event carries the session's current generation, so the new owner's events
/// apply after a promotion (generation 0 would be fenced off).
#[test]
fn session_events_carry_the_current_generation() {
    let mut m = configured_mesh();
    let a = session_with_standby(&mut m, true);
    // Before any promotion: generation 0, for new and existing sessions alike.
    let e = created_event(&hinject(
        &mut m,
        0,
        20,
        InjectOp::NickChange {
            session: sid(1),
            nick: "alice2".into(),
        },
    ));
    assert_eq!(e.session, Some((sid(1), Generation(0))));
    let e = created_event(&hinject(&mut m, 2, 21, connect(9, "zed")));
    assert_eq!(e.session, Some((sid(9), Generation(0))));
    hinject(
        &mut m,
        0,
        22,
        InjectOp::HydraPromote {
            session: sid(1),
            to: a,
            keep_old: false,
        },
    );
    // hub2 is the owner now, in generation 1.
    let ops = [
        InjectOp::NickChange {
            session: sid(1),
            nick: "alice3".into(),
        },
        InjectOp::Join {
            session: sid(1),
            channel: "#c".into(),
            key: None,
        },
        InjectOp::Away {
            session: sid(1),
            message: Some("brb".into()),
        },
    ];
    for (k, op) in ops.into_iter().enumerate() {
        let e = created_event(&hinject(&mut m, 1, 30 + k as u64, op));
        assert_eq!(e.session, Some((sid(1), Generation(1))), "op {k}");
    }
    for n in &m.nodes {
        let u = &n.state().users[&sid(1)];
        assert_eq!(u.nick, "alice3");
        assert_eq!(u.away.as_deref(), Some("brb"));
        assert!(n.state().channels.contains_key("#c"));
    }
    // A Hydra op of the new generation applies too: hub2 rekeys.
    let e = created_event(&hinject(
        &mut m,
        1,
        40,
        InjectOp::HydraRekey {
            session: sid(1),
            token_hash: [0x22; 32],
        },
    ));
    assert_eq!(e.session, Some((sid(1), Generation(1))));
    assert_eq!(
        m.nodes[2].state().users[&sid(1)]
            .hydra
            .as_ref()
            .map(|h| h.token_hash),
        Some([0x22; 32])
    );
}

#[test]
fn hydra_ops_are_validated_against_the_state() {
    let mut m = configured_mesh();
    register(&mut m, 0, 2, "noacct", None);
    register(&mut m, 0, 3, "bob", Some("acct"));
    let reason = |m: &mut Mesh, at: usize, op: InjectOp| refused(&hinject(m, at, 99, op));
    // Enable: unknown session, not the owner, no account.
    assert_eq!(
        reason(&mut m, 0, enable(7)).as_deref(),
        Some("unknown session")
    );
    assert_eq!(
        reason(&mut m, 1, enable(3)).as_deref(),
        Some("not the session owner")
    );
    assert_eq!(reason(&mut m, 0, enable(2)).as_deref(), Some("no account"));
    // Attach to a plain session.
    assert_eq!(
        reason(&mut m, 1, attach(3)).as_deref(),
        Some("not a hydra session")
    );

    let a = session_with_standby(&mut m, false);
    assert_eq!(
        reason(&mut m, 0, enable(1)).as_deref(),
        Some("already a hydra session")
    );
    // Attach on the owner's server, a second time on hub2, with another account or IP.
    assert_eq!(
        reason(&mut m, 0, attach(1)).as_deref(),
        Some("the owner's server cannot attach a standby")
    );
    assert_eq!(
        reason(&mut m, 1, attach(1)).as_deref(),
        Some("already attached on this server")
    );
    let wrong_account = InjectOp::HydraAttach {
        session: sid(1),
        account: "other".into(),
        ip: IP.into(),
    };
    assert_eq!(
        reason(&mut m, 2, wrong_account).as_deref(),
        Some("account mismatch")
    );
    let wrong_ip = InjectOp::HydraAttach {
        session: sid(1),
        account: "acct".into(),
        ip: "198.51.100.1".into(),
    };
    assert_eq!(reason(&mut m, 2, wrong_ip).as_deref(), Some("ip mismatch"));
    // Promote before the ack: not eligible. Ack and promote only by the owner.
    let promote = |to| InjectOp::HydraPromote {
        session: sid(1),
        to,
        keep_old: false,
    };
    assert_eq!(
        reason(&mut m, 0, promote(a)).as_deref(),
        Some("standby not eligible")
    );
    let unknown = AttachId {
        origin: origin(3),
        n: 77,
    };
    assert_eq!(
        reason(&mut m, 0, promote(unknown)).as_deref(),
        Some("unknown attachment")
    );
    let ack = |attach| InjectOp::HydraAck {
        session: sid(1),
        attach,
    };
    assert_eq!(
        reason(&mut m, 1, ack(a)).as_deref(),
        Some("not the session owner")
    );
    assert_eq!(
        reason(&mut m, 0, ack(unknown)).as_deref(),
        Some("unknown attachment")
    );
    let rekey = InjectOp::HydraRekey {
        session: sid(1),
        token_hash: TOKEN,
    };
    assert_eq!(
        reason(&mut m, 2, rekey).as_deref(),
        Some("not the session owner")
    );
    // Detach: by the owner or the standby's server only.
    let detach = |attach| InjectOp::HydraDetach {
        session: sid(1),
        attach,
        reason: "bye".into(),
    };
    assert_eq!(
        reason(&mut m, 2, detach(a)).as_deref(),
        Some("not the session owner")
    );
    assert_eq!(
        reason(&mut m, 1, detach(unknown)).as_deref(),
        Some("unknown attachment")
    );
    assert_eq!(reason(&mut m, 1, detach(a)), None);
    for n in &m.nodes {
        assert!(
            n.state().users[&sid(1)]
                .hydra
                .as_ref()
                .expect("hydra")
                .standbys
                .is_empty()
        );
    }
    // Five sessions per account.
    for s in 3..=6 {
        if s > 3 {
            register(&mut m, 0, s, &format!("u{s}"), Some("acct"));
        }
        assert_eq!(reason(&mut m, 0, enable(s)), None, "session {s}");
    }
    register(&mut m, 0, 8, "u8", Some("acct"));
    assert_eq!(
        reason(&mut m, 0, enable(8)).as_deref(),
        Some("too many hydra sessions for the account")
    );
}

#[test]
fn enable_needs_a_network_config() {
    let mut m = Mesh::new_with(3, &[(0, 1), (1, 2), (0, 2)], pinned);
    m.run();
    let mut ms = 500;
    while ms <= 3_000 {
        m.tick_all(ms);
        ms += 500;
    }
    register(&mut m, 0, 1, "alice", Some("acct"));
    assert_eq!(
        refused(&hinject(&mut m, 0, 10, enable(1))).as_deref(),
        Some("no network config")
    );
}

/// `AttachId.n` is the attach event's own seq: unique per origin, and still so after the node was serialised and
/// restored (hot reload).
#[test]
fn attach_ids_stay_unique_across_serialise_and_restore() {
    let mut m = configured_mesh();
    register(&mut m, 0, 1, "alice", Some("acct"));
    register(&mut m, 0, 2, "bob", Some("acct"));
    hinject(&mut m, 0, 10, enable(1));
    hinject(&mut m, 0, 11, enable(2));
    let first = attach_id(&hinject(&mut m, 1, 12, attach(1)));
    let blob = ircu3_core::encoding::encode(&m.nodes[1]);
    let restored: Node = ircu3_core::encoding::decode(&blob).expect("decode");
    m.nodes[1] = restored;
    let second = attach_id(&hinject(&mut m, 1, 13, attach(2)));
    assert_eq!((first.origin, second.origin), (origin(2), origin(2)));
    assert!(second.n > first.n, "{first} then {second}");
    for n in &m.nodes {
        assert!(
            n.state().users[&sid(2)]
                .hydra
                .as_ref()
                .expect("hydra")
                .standbys
                .contains_key(&second)
        );
    }
}

// ---- The node lease ----

/// Server 1 made a leaf among hubs 2-5 (roles of the effective network config), with an established link to hub2
/// (beacons of every hub arrive through it).
fn lease_node(edit: impl FnOnce(&mut NodeConfig)) -> Node {
    let mut n = node_with(1, 5, |c| {
        c.network.members[0].role = Role::Leaf;
        // These tests are about the lease: no Partition of the leaf's own (the hubs it hears only now and then
        // would be cut) changes the branch the echoes are counted on.
        c.partition_settle_ms = 60_000;
        edit(c);
    });
    establish(&mut n, 1, 2);
    n
}

/// Hub `s`'s beacon `beacon_no` echoing own beacon `echo` of hub1, arriving at `ms`.
fn echo(n: &mut Node, ms: u64, s: u32, beacon_no: u64, echo: u64) {
    let mut b = peer_beacon(s, beacon_no, 0);
    b.view = BTreeMap::from([(ServerId(1), echo), (ServerId(s), beacon_no)]);
    let d = Digest {
        entries: vec![DigestEntry {
            beacon: b,
            report: None,
        }],
    };
    let out = n.handle(t(ms), bytes(1, &Frame::Digest(d)));
    assert!(closes(&out).is_empty(), "{out:?}");
}

fn valid(n: &Node, ms: u64) -> bool {
    n.hydra_lease_valid(t(ms))
}

/// Final rule: a leaf's lease holds while any one hub of its current side confirms it, from the latest
/// confirmation.
#[test]
fn lease_holds_while_one_hub_confirms() {
    let mut n = lease_node(|_| {});
    assert_eq!(
        n.hydra_side_hubs(),
        [2, 3, 4, 5].into_iter().map(ServerId).collect()
    );
    tick(&mut n, 500); // own beacon 1
    tick(&mut n, 1_000); // own beacon 2
    assert!(!valid(&n, 1_000), "no hub confirmed");
    echo(&mut n, 1_100, 3, 1, 1);
    // hub3 confirms beacon 1 (sent at 500).
    assert_eq!(n.hydra_lease_until(t(1_100)), Some(3_500 * 1_000_000));
    echo(&mut n, 1_100, 2, 1, 2);
    // hub2 confirms beacon 2 (sent at 1000): the latest confirmation counts.
    assert_eq!(n.hydra_lease_until(t(1_100)), Some(4_000 * 1_000_000));
    assert!(valid(&n, 3_999));
    assert!(!valid(&n, 4_000));
    // Fresh echoes of a single hub keep extending it.
    tick(&mut n, 1_500); // own beacon 3
    echo(&mut n, 1_600, 4, 1, 3);
    assert!(valid(&n, 4_499));
    assert!(!valid(&n, 4_500));
}

/// `echo` from a hub reporting `branch`.
fn echo_on(n: &mut Node, ms: u64, s: u32, beacon_no: u64, echo: u64, branch: Option<BranchId>) {
    let mut b = peer_beacon(s, beacon_no, 0);
    b.view = BTreeMap::from([(ServerId(1), echo), (ServerId(s), beacon_no)]);
    b.branch = branch;
    let d = Digest {
        entries: vec![DigestEntry {
            beacon: b,
            report: None,
        }],
    };
    let out = n.handle(t(ms), bytes(1, &Frame::Digest(d)));
    assert!(closes(&out).is_empty(), "{out:?}");
}

/// A hub on another branch than ours (it applied a `Partition` without us, or a `Merge` we have not) may still
/// hear us and echo our beacons, but that is no promise it will not apply a promotion elsewhere: only its last echo
/// from our branch counts. Back on our branch, its echoes count again.
#[test]
fn only_echoes_from_this_branch_confirm() {
    let other: Option<BranchId> = Some((origin(4), 9));
    let mut n = lease_node(|_| {});
    tick(&mut n, 500);
    tick(&mut n, 1_000); // own beacon 2
    echo(&mut n, 1_100, 3, 1, 2);
    assert_eq!(n.hydra_lease_until(t(1_100)), Some(4_000 * 1_000_000));
    tick(&mut n, 1_500); // own beacon 3
    echo_on(&mut n, 1_600, 3, 2, 3, other);
    // hub3's echo of beacon 3 came from the other branch: its echo of beacon 2 (ours) still stands.
    assert_eq!(n.hydra_lease_until(t(1_600)), Some(4_000 * 1_000_000));
    tick(&mut n, 2_000);
    echo_on(&mut n, 2_100, 3, 3, 4, other);
    assert!(valid(&n, 3_999));
    assert!(!valid(&n, 4_000), "only other-branch echoes since");
    // hub3 back on our branch (say, after the Merge on both): it counts again.
    tick(&mut n, 4_500); // own beacon 5
    echo(&mut n, 4_600, 3, 4, 5);
    assert!(valid(&n, 4_600));
}

/// A one-way link: hub1's beacons no longer reach the hubs (their echo stops at beacon 2 while their own beacons
/// keep arriving), or theirs no longer reach hub1. Either way the lease runs out 3 s after the last echoed beacon.
#[test]
fn a_one_way_link_loses_the_lease() {
    // Outbound lost.
    let mut n = lease_node(|_| {});
    tick(&mut n, 500);
    tick(&mut n, 1_000);
    for s in [2, 3] {
        echo(&mut n, 1_100, s, 1, 2);
    }
    for (k, ms) in (1_500..=6_000).step_by(500).enumerate() {
        tick(&mut n, ms);
        for s in [2, 3] {
            echo(&mut n, ms + 50, s, 2 + k as u64, 2);
        }
        assert_eq!(valid(&n, ms + 50), ms + 50 < 4_000, "at {ms}");
    }
    // Inbound lost: confirmations stop arriving at all.
    let mut n = lease_node(|_| {});
    tick(&mut n, 500);
    tick(&mut n, 1_000);
    for s in [2, 3] {
        echo(&mut n, 1_100, s, 1, 2);
    }
    for ms in (1_500..=6_000).step_by(500) {
        tick(&mut n, ms);
        assert_eq!(valid(&n, ms), ms < 4_000, "at {ms}");
    }
}

/// Hub2's immediate echo of own beacon `of`, from `origin` on `branch`, arriving at `ms` on link 1 (to hub2).
fn immediate_echo(n: &mut Node, ms: u64, origin: OriginId, branch: Option<BranchId>, of: u64) {
    let e = Frame::Echo(EchoFrame { origin, branch, of });
    let out = n.handle(t(ms), bytes(1, &e));
    assert!(closes(&out).is_empty(), "{out:?}");
}

/// An idle mesh report announcing `interval_ms`.
fn report(interval_ms: u64) -> MeshReport {
    MeshReport {
        interval_ms,
        state: StateDigest {
            hash: [0; 8],
            applied: 0,
            rules_version: 1,
        },
        topology_rev: 0,
        topology: None,
    }
}

fn digest_of(beacon: Beacon, report: Option<MeshReport>) -> Frame {
    Frame::Digest(Digest {
        entries: vec![DigestEntry { beacon, report }],
    })
}

/// An immediate echo (`Frame::Echo`) confirms like a beacon's view, but only from the link's peer, from its current
/// origin, and while it reports our branch.
#[test]
fn an_immediate_echo_counts_only_from_the_link_peer_on_our_branch() {
    let mut n = lease_node(|_| {});
    // hub2 (the link peer) and hub3 (beacons relayed by hub2) are heard, echoing nothing yet.
    echo(&mut n, 100, 2, 1, 0);
    echo(&mut n, 100, 3, 1, 0);
    tick(&mut n, 500); // own beacon 1
    tick(&mut n, 1_000); // own beacon 2
    assert!(!valid(&n, 1_000));
    // hub3's echo cannot come on hub2's link.
    immediate_echo(&mut n, 1_100, origin(3), None, 2);
    assert!(!valid(&n, 1_100), "hub3 is not the link's peer");
    // Another incarnation of hub2 than the one heard.
    let stale = OriginId {
        server: ServerId(2),
        incarnation: Incarnation(7),
    };
    immediate_echo(&mut n, 1_100, stale, None, 2);
    assert!(!valid(&n, 1_100), "not hub2's current origin");
    // hub2 on another branch.
    immediate_echo(&mut n, 1_100, origin(2), Some((origin(4), 9)), 2);
    assert!(!valid(&n, 1_100), "hub2 reports another branch");
    // hub2 on ours: the beacons sent at 500 and 1000 are confirmed.
    immediate_echo(&mut n, 1_100, origin(2), None, 1);
    assert_eq!(n.hydra_lease_until(t(1_100)), Some(3_500 * MS));
    immediate_echo(&mut n, 1_150, origin(2), None, 2);
    assert_eq!(n.hydra_lease_until(t(1_150)), Some(4_000 * MS));
    // The checks of a beacon's echo apply: a number never sent confirms nothing.
    immediate_echo(&mut n, 1_200, origin(2), None, 9);
    assert_eq!(n.hydra_lease_until(t(1_200)), None);
}

/// A hub echoes a beacon of the server at the other end of the link at once, naming its origin, branch and the
/// beacon number; not a beacon relayed from another server, and not a hub's.
#[test]
fn a_hub_echoes_its_link_peers_beacon_at_once() {
    let leaves = |c: &mut NodeConfig| {
        c.network.members[1].role = Role::Leaf;
        c.network.members[3].role = Role::Leaf;
    };
    let echoes = |out: &[Output]| -> Vec<(LinkId, EchoFrame)> {
        sent_frames(out)
            .into_iter()
            .flat_map(|(l, fs)| fs.into_iter().map(move |f| (l, f)))
            .filter_map(|(l, f)| match f {
                Frame::Echo(e) => Some((l, e)),
                _ => None,
            })
            .collect()
    };
    // hub1 with leaf2 on link 1 and hub3 on link 2; leaf4 is heard through leaf2.
    let mut n = node_with(1, 4, leaves);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    let out = n.handle(t(100), bytes(1, &digest_of(peer_beacon(2, 1, 0), None)));
    assert_eq!(
        echoes(&out),
        [(
            LinkId(1),
            EchoFrame {
                origin: n.me,
                branch: None,
                of: 1
            }
        )]
    );
    // A beacon seen before is not echoed again; a newer one is.
    let out = n.handle(t(150), bytes(1, &digest_of(peer_beacon(2, 1, 0), None)));
    assert!(echoes(&out).is_empty());
    let out = n.handle(t(600), bytes(1, &digest_of(peer_beacon(2, 2, 0), None)));
    assert_eq!(echoes(&out).len(), 1);
    // Relayed (leaf4's beacon on leaf2's link), or from a hub: no echo.
    let out = n.handle(t(700), bytes(1, &digest_of(peer_beacon(4, 1, 0), None)));
    assert!(echoes(&out).is_empty());
    let out = n.handle(t(700), bytes(2, &digest_of(peer_beacon(3, 1, 0), None)));
    assert!(echoes(&out).is_empty());
    // A leaf never echoes.
    let mut leaf = node_with(2, 4, leaves);
    establish(&mut leaf, 1, 1);
    let out = leaf.handle(t(100), bytes(1, &digest_of(peer_beacon(1, 1, 0), None)));
    assert!(echoes(&out).is_empty());
}

/// Own beacons every heartbeat (beacon `k` at `500 k`); hub2's own beacons every 2 s (it is idle), arriving half a
/// round trip (`rtt_ms`) after it sent them, with the echo it held then; with `immediate`, each own beacon also
/// echoed at once by hub2, arriving one round trip after it was sent. Returns the times in `[from, to)` (50 ms
/// steps) at which the lease did not hold.
fn lapses_at_round_trip(rtt_ms: u64, immediate: bool, from: u64, to: u64) -> Vec<u64> {
    let mut n = lease_node(|_| {});
    let one_way = rtt_ms / 2;
    let mut hub_no = 0;
    let mut lapses = Vec::new();
    for ms in (50..to).step_by(50) {
        if ms.is_multiple_of(500) {
            tick(&mut n, ms);
        }
        if ms >= one_way && (ms - one_way).is_multiple_of(2_000) {
            hub_no += 1;
            let mut b = peer_beacon(2, hub_no, 0);
            // hub2 follows this node onto every branch it moves to (it is cut off from hubs 3-5).
            b.branch = n.log.branch_id();
            b.view = BTreeMap::from([(ServerId(2), hub_no)]);
            // The latest own beacon that had reached hub2 when it sent this one.
            let heard = ms.saturating_sub(2 * one_way) / 500;
            if ms >= 2 * one_way && heard > 0 {
                b.view.insert(ServerId(1), heard);
            }
            let out = n.handle(t(ms), bytes(1, &digest_of(b, Some(report(2_000)))));
            assert!(closes(&out).is_empty(), "{out:?}");
        }
        if immediate && ms > rtt_ms && (ms - rtt_ms).is_multiple_of(500) {
            let branch = n.log.branch_id();
            immediate_echo(&mut n, ms, origin(2), branch, (ms - rtt_ms) / 500);
        }
        if ms >= from && !valid(&n, ms) {
            lapses.push(ms);
        }
    }
    lapses
}

/// The lease holds without a gap behind a 2.3 s round trip to an idle hub: each own beacon is confirmed by an
/// immediate echo 2.3 s after it was sent, inside the 3 s lease of the one before. With only the echoes in the hub's
/// idle beacons it lapses for part of every 2 s.
#[test]
fn the_lease_holds_behind_a_long_round_trip() {
    assert_eq!(
        lapses_at_round_trip(2_300, true, 3_000, 30_000),
        Vec::<u64>::new()
    );
    let without = lapses_at_round_trip(2_300, false, 3_000, 30_000);
    assert!(without.len() > 100, "{without:?}");
}

/// A hub backs off like any member: a leaf beaconing at the heartbeat does not keep it there, nor does a leaf's
/// wake-up pull its next tick in.
#[test]
fn idle_hubs_back_off_again() {
    let mut n = node_with(1, 3, |c| {
        c.network.members[1].role = Role::Leaf;
        c.beacon_idle_after_ms = 1_000;
    });
    establish(&mut n, 1, 2);
    let mut leaf_no = 0;
    let mut leaf = |n: &mut Node, ms: u64| {
        leaf_no += 1;
        let b = peer_beacon(2, leaf_no, 0);
        n.handle(t(ms), bytes(1, &digest_of(b, Some(report(500)))))
    };
    for ms in (500..=4_000).step_by(500) {
        leaf(&mut n, ms - 100);
        tick(&mut n, ms);
    }
    assert!(reachable(&n).contains(&2));
    assert_eq!(
        n.beacon_interval_ms, 2_000,
        "backed off with the leaf at the heartbeat"
    );
    // The leaf announcing the heartbeat interval again does not move the hub's next tick.
    let out = leaf(&mut n, 4_100);
    assert_eq!(beacon_timers(&out), Vec::<u64>::new());
}

/// Idle back-off: a beacon announcing a 2 s interval (stretch 4) is honoured by the hubs for 4 reachability
/// timeouts, so its confirmation holds 3 x 2000 ms longer; a wake-up (stretch 1 again) caps that at once.
#[test]
fn idle_stretch_extends_the_lease_and_a_wake_up_caps_it() {
    let mut n = lease_node(|c| c.beacon_idle_after_ms = 1_000);
    tick(&mut n, 100); // own beacon 1, active (the reachable set just formed)
    tick(&mut n, 1_500); // own beacon 2, idle: 2000 ms announced
    assert_eq!(n.beacon_interval_ms, 2_000);
    for s in [2, 3] {
        echo(&mut n, 1_600, s, 1, 2);
    }
    // 1500 + 3 x 2000 + 3000: far beyond the unstretched 4500.
    assert_eq!(n.hydra_lease_until(t(1_600)), Some(10_500 * 1_000_000));
    assert!(valid(&n, 10_000));
    assert!(!valid(&n, 10_500));
    // The hubs became reachable: activity, so beacon 3 goes out at the heartbeat (stretch 1) and the receivers
    // will drop hub1 2000 ms after it. The old echo now counts only from 2000.
    tick(&mut n, 2_000);
    assert_eq!(n.beacon_interval_ms, 500);
    assert!(valid(&n, 4_999));
    assert!(!valid(&n, 5_000));
}

/// Echoes from a voting member's previous life, or of a number never sent, confirm nothing; neither do leaves.
#[test]
fn impossible_echoes_are_ignored() {
    let mut n = lease_node(|_| {});
    tick(&mut n, 500);
    // Beacon 9 was never sent; beacon 1 "echoed" by a beacon that arrived before it was sent is not possible.
    echo(&mut n, 600, 2, 1, 9);
    echo(&mut n, 400, 3, 1, 1);
    assert_eq!(n.hydra_lease_until(t(600)), None);
}

/// A hub of the current side needs no confirmation (no side that promotes leaves it out), whatever its votes, even
/// with no link at all; a leaf never holds it by itself.
#[test]
fn a_hub_needs_no_confirmation_and_a_leaf_holds_none_alone() {
    let n = node(1, 1);
    assert_eq!(n.hydra_lease_until(t(0)), Some(u64::MAX));
    assert!(valid(&n, 1_000_000));
    // One hub of five, without votes and without any echo.
    let n = node_with(1, 5, |c| c.network.members[0].votes = Some(0));
    assert_eq!(n.hydra_lease_until(t(0)), Some(u64::MAX));
    let mut net = network(1);
    net.members.push(Member {
        name: "leaf9".into(),
        id: ServerId(9),
        role: Role::Leaf,
        address: Some("leaf9:7000".into()),
        cert_sha256: vec!["0".repeat(64)],
        key_sha256: Vec::new(),
        votes: None,
        client_address: None,
    });
    let cfg = NodeConfig::with_defaults("leaf9", ServerId(9), net);
    let leaf = genesis(Node::new(cfg, Incarnation(109), t(0)).0);
    assert!(!valid(&leaf, 0));
}

/// The echo (`Beacon::view`) the lease reads comes from hubs, by role (final rule): a hub without votes fills it, a
/// leaf with votes leaves it empty.
#[test]
fn hubs_echo_by_role_not_votes() {
    for (role, votes, echoes) in [(Role::Hub, Some(0), true), (Role::Leaf, Some(3), false)] {
        let mut n = node_with(1, 3, |c| {
            c.network.members[0].role = role;
            c.network.members[0].votes = votes;
        });
        establish(&mut n, 1, 2);
        let out = tick(&mut n, 500);
        let views: Vec<BTreeMap<ServerId, u64>> = sent_frames(&out)
            .into_values()
            .flatten()
            .filter_map(|f| match f {
                Frame::Digest(d) => Some(d.entries),
                _ => None,
            })
            .flatten()
            .filter(|e| e.beacon.origin.server == ServerId(1))
            .map(|e| e.beacon.view)
            .collect();
        assert!(!views.is_empty(), "{role:?}: no own beacon sent");
        assert!(
            views.iter().all(|v| v.is_empty() != echoes),
            "{role:?} with votes {votes:?}: {views:?}"
        );
    }
}

fn ids(v: &[u32]) -> std::collections::BTreeSet<ServerId> {
    v.iter().copied().map(ServerId).collect()
}

/// Owner-uplink domain (hydra.md): only hubs of the session's domain confirm its lease. A hub of the side outside
/// the domain, a server that is not a hub, and an empty domain confirm nothing; the latest confirmation of a domain
/// hub counts.
#[test]
fn only_hubs_of_the_sessions_domain_confirm_its_lease() {
    let mut n = lease_node(|_| {});
    tick(&mut n, 500); // own beacon 1
    tick(&mut n, 1_000); // own beacon 2
    echo(&mut n, 1_100, 2, 1, 2);
    assert_eq!(
        n.hydra_domain_lease_until(&ids(&[2, 3]), t(1_100)),
        Some(4_000 * 1_000_000)
    );
    assert_eq!(n.hydra_domain_lease_until(&ids(&[3]), t(1_100)), None);
    assert_eq!(n.hydra_domain_lease_until(&ids(&[]), t(1_100)), None);
    // Server 1 (this leaf) and an unknown server 9 are no hubs: listing them confirms nothing.
    assert_eq!(n.hydra_domain_lease_until(&ids(&[1, 9]), t(1_100)), None);
    echo(&mut n, 1_150, 3, 1, 1);
    assert_eq!(
        n.hydra_domain_lease_until(&ids(&[3]), t(1_150)),
        Some(3_500 * 1_000_000)
    );
    // The side-wide lease is the domain lease over every hub of the side.
    assert_eq!(
        n.hydra_lease_until(t(1_150)),
        n.hydra_domain_lease_until(&ids(&[2, 3, 4, 5]), t(1_150))
    );
}

/// A hub of the session's domain needs no confirmation; a hub outside it needs one from a hub of the domain like a
/// leaf.
#[test]
fn a_hub_needs_no_confirmation_only_inside_the_domain() {
    let n = node_with(1, 5, |_| {});
    assert_eq!(
        n.hydra_domain_lease_until(&ids(&[1, 2]), t(0)),
        Some(u64::MAX)
    );
    assert_eq!(n.hydra_domain_lease_until(&ids(&[2, 3]), t(0)), None);
}

// ---- Owner-uplink domain (hydra.md "Owner-uplink domain") ----

/// A server declares its uplinks from its own effective network config: a hub itself; a leaf its link neighbours that
/// are hubs (a leaf neighbour, or a hub it has no link to, is no uplink).
#[test]
fn uplinks_are_the_hub_link_neighbours_or_the_hub_itself() {
    let n = node_with(2, 5, |_| {});
    assert_eq!(n.hydra_uplinks(), ids(&[2]));
    let leaf = node_with(1, 5, |c| {
        c.network.members[0].role = Role::Leaf;
        c.network.members[4].role = Role::Leaf;
        c.network
            .links
            .retain(|l| !(l.a == "hub1" && l.b == "hub3") && !(l.a == "hub3" && l.b == "hub1"));
    });
    assert_eq!(leaf.hydra_uplinks(), ids(&[2, 4]));
    let alone = node_with(1, 3, |c| {
        c.network.members[0].role = Role::Leaf;
        c.network.links.retain(|l| l.a != "hub1" && l.b != "hub1");
    });
    assert_eq!(alone.hydra_uplinks(), ids(&[]));
}

/// The node carries its declared uplinks in `HydraEnable` and `HydraAttach` (a hub declares itself).
#[test]
fn enable_and_attach_carry_the_declared_uplinks() {
    let mut m = configured_mesh();
    register(&mut m, 0, 1, "alice", Some("acct"));
    let out = hinject(&mut m, 0, 10, enable(1));
    match &created_event(&out).payload {
        Payload::HydraEnable { uplinks, .. } => assert_eq!(*uplinks, ids(&[1])),
        other => panic!("{other:?}"),
    }
    let out = hinject(&mut m, 1, 11, attach(1));
    match &created_event(&out).payload {
        Payload::HydraAttach { uplinks, .. } => assert_eq!(*uplinks, ids(&[2])),
        other => panic!("{other:?}"),
    }
    let st = m.nodes[2].state();
    let h = st.users[&sid(1)].hydra.as_ref().expect("hydra");
    assert_eq!(h.domain, ids(&[1]));
    assert_eq!(
        h.standbys
            .values()
            .map(|s| s.uplinks.clone())
            .collect::<Vec<_>>(),
        vec![ids(&[2])]
    );
}

/// An `Introduce` with a token hash becomes `HydraIntroduce` carrying this server's declared uplinks: every node
/// holds the user as a Hydra session from its introduction, primary attachment `(origin, seq)` of that event.
#[test]
fn introduce_with_a_token_hash_starts_a_hydra_session() {
    let mut m = configured_mesh();
    let out = hinject(
        &mut m,
        1,
        10,
        InjectOp::Introduce {
            account_id: 0,
            account_flags: 0,
            tls_fingerprint: None,
            session: sid(1),
            nick: "alice".into(),
            ident: "i".into(),
            host: "h".into(),
            ip: IP.into(),
            realname: "r".into(),
            account: Some("acct".into()),
            umodes: Default::default(),
            tls: true,
            invisible: false,
            hydra: Some(TOKEN),
        },
    );
    assert_eq!(refused(&out), None);
    let ev = created_event(&out);
    match &ev.payload {
        Payload::HydraIntroduce {
            token_hash,
            uplinks,
            ip,
            ..
        } => assert_eq!((*token_hash, uplinks, ip.as_str()), (TOKEN, &ids(&[2]), IP)),
        other => panic!("{other:?}"),
    }
    assert_eq!(ev.session, Some((sid(1), Generation(0))));
    for n in &m.nodes {
        let h = n.state().users[&sid(1)].hydra.clone().expect("hydra");
        assert_eq!(
            h.primary,
            AttachId {
                origin: ev.origin,
                n: ev.seq
            }
        );
        assert_eq!((h.token_hash, h.domain), (TOKEN, ids(&[2])));
    }
}

/// A Hydra session's introduction drops an account `UserAccount` would not take, as a plain introduction does. A
/// session needs an account, so apply introduces the user without one and without the session.
#[test]
fn introduce_with_a_token_hash_drops_an_invalid_account() {
    let mut m = configured_mesh();
    let out = hinject(
        &mut m,
        1,
        10,
        InjectOp::Introduce {
            account_id: 5,
            account_flags: 2,
            tls_fingerprint: None,
            session: sid(1),
            nick: "alice".into(),
            ident: "i".into(),
            host: "h".into(),
            ip: IP.into(),
            realname: "r".into(),
            account: Some("abcdefghijklm".into()),
            umodes: Default::default(),
            tls: true,
            invisible: false,
            hydra: Some(TOKEN),
        },
    );
    assert_eq!(refused(&out), None);
    match created_event(&out).payload {
        Payload::HydraIntroduce {
            account,
            account_id,
            account_flags,
            token_hash,
            ..
        } => assert_eq!(
            (account, account_id, account_flags, token_hash),
            (None, 0, 0, TOKEN)
        ),
        other => panic!("{other:?}"),
    }
    for n in &m.nodes {
        let u = &n.state().users[&sid(1)];
        assert!(u.hydra.is_none());
        assert_eq!(u.account, None);
        assert_eq!(u.account_meta, Default::default());
    }
}

/// `HYDRA ENABLE` on a server that declares no uplink is refused: the domain would be empty.
#[test]
fn enable_is_refused_without_an_uplink() {
    let mut m = configured_mesh();
    register(&mut m, 0, 1, "alice", Some("acct"));
    // hub1 becomes a leaf without any link in its own effective config.
    m.nodes[0].network.members[0].role = Role::Leaf;
    m.nodes[0]
        .network
        .links
        .retain(|l| l.a != "hub1" && l.b != "hub1");
    assert_eq!(
        refused(&hinject(&mut m, 0, 10, enable(1))).as_deref(),
        Some("no hub uplink in the network config")
    );
}
