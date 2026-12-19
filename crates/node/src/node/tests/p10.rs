//! The P10 border in the node (p10-border.md): `InjectOp::P10Ops` is refused without a configured border, on any member but the border, and over the batch caps; an accepted batch is one `P10Ops` event
//! that applies on every node of a 3-hub mesh; its applied mark and the unacked backlog (backpressure) are what the
//! border's irc layer reads.

use ircu3_core::netconfig::{self, NetConfig, NetRole};
use ircu3_core::p10::{ClientNumeric, P10Config, P10Op, ServerFlags, ServerNumeric};
use ircu3_core::state::{AccountMeta, UserModes};

use super::hydra::{hinject, refused};
use super::*;
use crate::node::p10::{MAX_P10_BACKLOG, MAX_P10_BATCH_BYTES, MAX_P10_BATCH_OPS, P10_BACKLOG_HIGH};
use crate::node::{P10LinkGate, P10Refusal};

const SECRET: [u8; 32] = [7; 32];
const OURS: ServerNumeric = ServerNumeric(9);
const HUB: ServerNumeric = ServerNumeric(1);
/// A P10 user's session (the border derives these; any id serves here).
const P1: u8 = 0xf1;

/// Every node pins `SECRET`.
/// Every node pins the test admin key. The hub lease's settle time is off: the gate tests below are about the other
/// conditions; `the_gate_waits_for_the_hub_lease_to_settle` sets it.
fn pinned(c: &mut NodeConfig) {
    c.admin_key = Some(netconfig::public_key(&SECRET));
    c.p10_lease_stable_ms = 0;
}

fn p10_config(gateway: &str) -> P10Config {
    P10Config {
        name: "mesh.example.net".into(),
        numeric: OURS,
        description: "the mesh".into(),
        gateway: gateway.into(),
        oper_class: "oper".into(),
        uworld: Vec::new(),
        servers: Vec::new(),
        uplinks: vec!["hub.p10.example.net".into()],
        network_features: false,
        network_time: false,
    }
}

/// Makes member `name` a gateway member (zero votes, no mesh address), as the `p10` table requires of its host.
fn make_gateway(c: &mut NetConfig, name: &str) {
    let m = c
        .members
        .iter_mut()
        .find(|m| m.name == name)
        .expect("member");
    m.role = NetRole::Gateway;
    m.votes = 0;
    m.address = None;
}

/// hub1-hub3 fully meshed, `network(3)` (edited by `edit`) applied as signed config 1.
fn mesh_with(edit: impl FnOnce(&mut NetConfig)) -> Mesh {
    let mut m = Mesh::new_with(3, &[(0, 1), (1, 2), (0, 2)], pinned);
    m.run();
    let mut ms = 500;
    while ms <= 3_000 {
        m.tick_all(ms);
        ms += 500;
    }
    let mut config = network(3).to_net_config(1, netconfig::public_key(&SECRET));
    edit(&mut config);
    let out = m.nodes[0].handle(
        t(3_100),
        Input::ProposeNetworkConfig {
            request: RequestId(900),
            signature: config.sign(&SECRET),
            config,
            expect_head: None,
        },
    );
    assert_eq!(refused(&out), None);
    m.absorb(0, out);
    m.run();
    for (i, n) in m.nodes.iter().enumerate() {
        assert!(n.state().network.is_some(), "node {i}");
    }
    m
}

/// A mesh whose border is hub1, made a gateway member.
fn border_mesh() -> Mesh {
    mesh_with(|c| {
        make_gateway(c, "hub1");
        c.p10 = Some(Box::new(p10_config("hub1")));
    })
}

fn server_op() -> P10Op {
    P10Op::Server {
        numeric: HUB,
        name: "hub.p10.example.net".into(),
        uplink: OURS,
        hops: 1,
        start_ts: 1_767_225_000,
        link_ts: 1_767_225_600,
        protocol: 10,
        bursting: true,
        flags: ServerFlags {
            hub: true,
            ..ServerFlags::default()
        },
        description: "a P10 hub".into(),
    }
}

fn nick_op(s: u8, nick: &str, numeric: u32) -> P10Op {
    P10Op::Nick {
        session: sid(s),
        server: HUB,
        numeric: ClientNumeric(numeric),
        nick: nick.into(),
        ts: 1_767_225_500,
        ident: "u".into(),
        host: "p10.example.org".into(),
        ip: "198.51.100.7".into(),
        realname: "a P10 user".into(),
        invisible: false,
        oper: false,
        umodes: UserModes::default(),
        account: None,
        account_meta: AccountMeta::default(),
    }
}

fn batch(ops: Vec<P10Op>) -> InjectOp {
    InjectOp::P10Ops { ops }
}

/// The peer's server and one user behind it.
fn link_batch() -> InjectOp {
    batch(vec![server_op(), nick_op(P1, "carol", 0)])
}

#[test]
fn p10_ops_need_a_configured_border() {
    let mut m = mesh_with(|_| {});
    let out = hinject(&mut m, 0, 1, link_batch());
    assert_eq!(
        refused(&out).as_deref(),
        Some(P10Refusal::NoBorder.to_string().as_str())
    );
    assert_eq!(m.nodes[0].p10_gateway(), None);
    assert!(!m.nodes[0].is_p10_gateway());
}

#[test]
fn only_the_border_may_submit_a_batch() {
    let mut m = border_mesh();
    for (i, n) in m.nodes.iter().enumerate() {
        assert_eq!(n.p10_gateway(), Some(ServerId(1)), "node {i}");
        assert_eq!(n.is_p10_gateway(), i == 0, "node {i}");
    }
    let out = hinject(&mut m, 1, 1, link_batch());
    assert_eq!(
        refused(&out).as_deref(),
        Some(P10Refusal::NotBorder.to_string().as_str())
    );
    for n in &m.nodes {
        assert!(n.state().p10.is_empty());
    }
}

#[test]
fn a_border_batch_is_one_event_applied_on_every_node() {
    let mut m = border_mesh();
    let out = hinject(&mut m, 0, 1, link_batch());
    assert_eq!(refused(&out), None);
    let ev = created_event(&out);
    assert_eq!(ev.session, None);
    assert!(matches!(&ev.payload, Payload::P10Ops { ops } if ops.len() == 2));
    // Applied at creation: the irc layer may diff at once.
    assert!(m.nodes[0].p10_applied(ev.seq));
    assert_eq!(m.nodes[0].p10_unapplied(), None);
    for (i, n) in m.nodes.iter().enumerate() {
        let s = n.state();
        assert_eq!(s.p10.owner, Some(m.nodes[0].origin()), "node {i}");
        assert!(s.p10.servers.contains_key(&HUB), "node {i}");
        assert!(s.p10.users.contains_key(&sid(P1)), "node {i}");
        assert_eq!(s.users[&sid(P1)].nick, "carol", "node {i}");
    }
    // Link loss: the border's irc layer submits a SQUIT of our own numeric, which drops the P10 side everywhere.
    let out = hinject(
        &mut m,
        0,
        2,
        batch(vec![P10Op::Squit {
            numeric: OURS,
            reason: "link closed".into(),
        }]),
    );
    assert_eq!(refused(&out), None);
    for (i, n) in m.nodes.iter().enumerate() {
        assert!(n.state().p10.is_empty(), "node {i}");
        assert!(!n.state().users.contains_key(&sid(P1)), "node {i}");
    }
}

#[test]
fn batches_over_the_caps_are_refused() {
    let mut m = border_mesh();
    let out = hinject(&mut m, 0, 1, batch(Vec::new()));
    assert_eq!(
        refused(&out).as_deref(),
        Some(P10Refusal::EmptyBatch.to_string().as_str())
    );
    let ops = (0..=MAX_P10_BATCH_OPS)
        .map(|_| P10Op::EndOfBurst { numeric: HUB })
        .collect();
    let out = hinject(&mut m, 0, 2, batch(ops));
    assert_eq!(
        refused(&out).as_deref(),
        Some(P10Refusal::TooManyOps.to_string().as_str())
    );
    // Few ops, too many bytes: 8 quits of 9 KiB reasons.
    let ops = (0..8)
        .map(|i| P10Op::Quit {
            session: sid(i),
            reason: "x".repeat(MAX_P10_BATCH_BYTES / 8 + 1),
        })
        .collect();
    let out = hinject(&mut m, 0, 3, batch(ops));
    assert_eq!(
        refused(&out).as_deref(),
        Some(P10Refusal::TooLarge.to_string().as_str())
    );
    // Exactly at the op cap is fine.
    let ops = (0..MAX_P10_BATCH_OPS)
        .map(|_| P10Op::EndOfBurst { numeric: HUB })
        .collect();
    let out = hinject(&mut m, 0, 4, batch(ops));
    assert_eq!(refused(&out), None);
}

#[test]
fn unacked_batches_are_the_backlog_and_its_cap_refuses() {
    let mut m = border_mesh();
    assert_eq!(m.nodes[0].p10_backlog(), 0);
    assert!(!m.nodes[0].p10_backpressure());
    // Created but not yet sent on: no peer acked them.
    for k in 0..P10_BACKLOG_HIGH {
        let out = inject(
            &mut m.nodes[0],
            10 + k as u64,
            batch(vec![P10Op::EndOfBurst { numeric: HUB }]),
        );
        assert_eq!(refused(&out), None);
        m.absorb(0, out);
    }
    assert_eq!(m.nodes[0].p10_backlog(), P10_BACKLOG_HIGH);
    assert!(m.nodes[0].p10_backpressure());
    for k in P10_BACKLOG_HIGH..MAX_P10_BACKLOG {
        let out = inject(
            &mut m.nodes[0],
            10 + k as u64,
            batch(vec![P10Op::EndOfBurst { numeric: HUB }]),
        );
        assert_eq!(refused(&out), None, "batch {k}");
        m.absorb(0, out);
    }
    let out = inject(
        &mut m.nodes[0],
        9_999,
        batch(vec![P10Op::EndOfBurst { numeric: HUB }]),
    );
    assert_eq!(
        refused(&out).as_deref(),
        Some(P10Refusal::BacklogFull.to_string().as_str())
    );
    // The peers ack: the backlog drains.
    m.run();
    assert_eq!(m.nodes[0].p10_backlog(), 0);
    assert!(!m.nodes[0].p10_backpressure());
}

#[test]
fn a_confirm_timeout_takes_a_batch_out_of_the_backlog() {
    let mut m = border_mesh();
    let out = inject(&mut m.nodes[0], 1, link_batch());
    let seq = created_event(&out).seq;
    // Never delivered: no ack, then the ack timeout.
    assert_eq!(m.nodes[0].p10_backlog(), 1);
    let out = m.nodes[0].handle(
        t(60_000),
        Input::TimerFired {
            timer: TimerId::AckTimeout { seq },
        },
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::ConfirmTimeout { seq: s, .. } if *s == seq))
    );
    assert_eq!(m.nodes[0].p10_backlog(), 0);
}

#[test]
fn the_backlog_survives_serialise_and_restore() {
    let mut m = border_mesh();
    let out = inject(&mut m.nodes[0], 1, link_batch());
    assert_eq!(refused(&out), None);
    // The core `Log` has struct-keyed maps, so JSON cannot carry a `Node`; postcard can (the handover's MessagePack
    // is named, so a node from before restores with the field's default, an empty book).
    let bin = ircu3_core::encoding::encode(&m.nodes[0]);
    let copy: Node = ircu3_core::encoding::decode(&bin).expect("restore");
    assert_eq!(copy.p10_backlog(), 1);
    assert_eq!(copy.p10_unapplied(), None);
}

/// p10-border.md §4.5: a remote query for a P10 entity goes to the border over the existing query frames; the
/// border's answer comes back as the query's reply. The node adds no routing of its own.
#[test]
fn a_query_for_the_p10_side_reaches_the_border_and_its_reply_returns() {
    let mut m = border_mesh();
    let border = m.nodes[2].p10_gateway().expect("a border");
    let out = m.nodes[2].handle(
        t(m.now_ms),
        Input::Query {
            id: RequestId(5),
            to: border,
            payload: b"WHOIS carol".to_vec(),
        },
    );
    assert_eq!(refused(&out), None);
    m.absorb(2, out);
    m.run();
    let from = m.nodes[2].origin();
    assert!(m.queries[0].iter().any(|o| matches!(
        o,
        Output::Query { from: f, id: RequestId(5), payload } if *f == from && payload == b"WHOIS carol"
    )));
    let out = m.nodes[0].handle(
        t(m.now_ms),
        Input::QueryReply {
            to: from,
            id: RequestId(5),
            payload: b"311 carol".to_vec(),
        },
    );
    m.absorb(0, out);
    m.run();
    assert!(m.queries[2].iter().any(|o| matches!(
        o,
        Output::QueryReply { id: RequestId(5), payload, .. } if payload == b"311 carol"
    )));
    // The border answers its own clients locally: a query to this server is refused.
    let out = m.nodes[0].handle(
        t(m.now_ms),
        Input::Query {
            id: RequestId(6),
            to: border,
            payload: b"x".to_vec(),
        },
    );
    assert_eq!(refused(&out).as_deref(), Some("no such server"));
}

// ---- The link gate ----

/// Fires every node's beacon timer every 500 ms from `from` to `to` (both included).
fn tick_through(m: &mut Mesh, from: u64, to: u64) {
    let mut ms = from;
    while ms <= to {
        m.tick_all(ms);
        ms += 500;
    }
}

fn gate(m: &Mesh, i: usize, ms: u64) -> P10LinkGate {
    m.nodes[i].p10_link_gate(t(ms))
}

/// The border mesh, settled: hub1 heard (and echoed) by both hubs.
fn settled_border() -> Mesh {
    let mut m = border_mesh();
    tick_through(&mut m, 3_500, 5_000);
    m
}

/// Signed config `version`, proposed at node `at` at `ms`: the link moves to `gateway`, every other member is a
/// hub, and `heavy` (a hub) holds 2 votes, so a side without hub1 still has a quorum.
fn move_link(m: &mut Mesh, at: usize, ms: u64, version: u64, gateway: &str, heavy: &str) {
    let mut config = network(3).to_net_config(version, netconfig::public_key(&SECRET));
    make_gateway(&mut config, gateway);
    config
        .members
        .iter_mut()
        .find(|m| m.name == heavy)
        .expect("member")
        .votes = 2;
    config.p10 = Some(Box::new(p10_config(gateway)));
    let out = m.nodes[at].handle(
        t(ms),
        Input::ProposeNetworkConfig {
            request: RequestId(900 + version),
            signature: config.sign(&SECRET),
            config,
            expect_head: None,
        },
    );
    assert_eq!(refused(&out), None);
    m.now_ms = ms;
    m.absorb(at, out);
    m.run();
    let named = m.nodes[at]
        .p10_gateway()
        .and_then(|g| m.nodes[at].network().member_by_id(g))
        .map(|g| g.name.clone());
    assert_eq!(named.as_deref(), Some(gateway));
}

/// Signed config 2, proposed at hub3 (node 2) at `ms`: the link moves to hub2, hub1 becomes a hub again.
fn move_to_hub2(m: &mut Mesh, ms: u64) {
    move_link(m, 2, ms, 2, "hub2", "hub3");
}

/// The fenced previous gateways of node `i`'s state, by server.
fn fences(m: &Mesh, i: usize) -> Vec<ServerId> {
    m.nodes[i]
        .state()
        .p10
        .previous_gateways
        .keys()
        .copied()
        .collect()
}

/// hub1 cut off from both hubs (its frames dropped both ways), then the link moved to hub2: hub2 holds the fence on
/// hub1, which has not seen the new config.
fn moved_while_cut_off() -> Mesh {
    let mut m = settled_border();
    m.block(0, 1);
    m.block(0, 2);
    move_to_hub2(&mut m, 5_100);
    assert!(m.nodes[0].is_p10_gateway(), "hub1 has not seen config 2");
    assert!(m.nodes[1].is_p10_gateway());
    assert_eq!(fences(&m, 1), [ServerId(1)]);
    m
}

/// Only the configured gateway may link, and only while a hub of its side confirms it: cut off from every hub, it
/// may not once the lease lapses (`hydra_lease_ms` after the last confirmed beacon), and may again once confirmed.
#[test]
fn the_gateway_may_link_only_while_a_hub_confirms_it() {
    let mut m = settled_border();
    assert_eq!(gate(&m, 0, 5_000), P10LinkGate::Open);
    assert!(m.nodes[0].p10_may_link(t(5_000)));
    for i in [1, 2] {
        assert_eq!(gate(&m, i, 5_000), P10LinkGate::OtherGateway, "node {i}");
        assert!(!m.nodes[i].p10_may_link(t(5_000)));
    }
    m.block(0, 1);
    m.block(0, 2);
    tick_through(&mut m, 5_500, 6_000);
    assert_eq!(
        gate(&m, 0, 6_000),
        P10LinkGate::Open,
        "the lease still holds"
    );
    // The last confirmation echoes the beacon sent at 5000 at the latest: the lease ends by 8000.
    let lapse = (6_000..10_000)
        .step_by(50)
        .find(|&ms| gate(&m, 0, ms) == P10LinkGate::NoHub);
    assert!(lapse.is_some_and(|ms| ms <= 8_000), "{lapse:?}");
    assert_eq!(P10LinkGate::NoHub.reason(), Some("No hub reachable"));
    m.blocked.clear();
    tick_through(&mut m, 6_500, 7_500);
    assert_eq!(gate(&m, 0, 9_000), P10LinkGate::Open, "confirmed again");
}

/// The gate reopens only once the hub lease has held without a lapse for `p10_lease_stable_ms`: at start-up, and
/// again after a lapse, the gateway waits in `LeaseSettling` though the lease holds.
#[test]
fn the_gate_waits_for_the_hub_lease_to_settle() {
    let mut m = mesh_with(|c| {
        make_gateway(c, "hub1");
        c.p10 = Some(Box::new(p10_config("hub1")));
    });
    for n in &mut m.nodes {
        n.cfg.p10_lease_stable_ms = 2_000;
    }
    // The lease first holds once the config naming hub1 is applied (3100) and hub1 hears an echo.
    tick_through(&mut m, 3_500, 4_500);
    assert!(m.nodes[0].hydra_lease_valid(t(4_500)));
    let since = m.nodes[0].hub_lease_since.expect("the lease holds");
    assert_eq!(gate(&m, 0, 4_500), P10LinkGate::LeaseSettling);
    assert_eq!(
        P10LinkGate::LeaseSettling.reason(),
        Some("Waiting for the hub lease to settle")
    );
    // Ticks every 500 ms up to the first tick at least 2 s after `since`.
    let settled = |since: u64| (since / 1_000_000 + 2_000).div_ceil(500) * 500;
    let cut = settled(since);
    tick_through(&mut m, 5_000, cut);
    assert_eq!(m.nodes[0].hub_lease_since, Some(since), "no lapse");
    assert_eq!(gate(&m, 0, cut), P10LinkGate::Open);
    // Cut off right after the beacon at `cut` was echoed: the lease lapses 3 s later (NoHub), and the settle time
    // starts over once it holds again. Unblocked before the links' idle timeout (4 s) closes them.
    m.block(0, 1);
    m.block(0, 2);
    tick_through(&mut m, cut + 500, cut + 3_000);
    assert_eq!(gate(&m, 0, cut + 3_000), P10LinkGate::NoHub);
    assert_eq!(m.nodes[0].hub_lease_since, None);
    m.blocked.clear();
    tick_through(&mut m, cut + 3_500, cut + 4_000);
    let again = m.nodes[0].hub_lease_since.expect("confirmed again");
    assert!(again > since);
    assert_eq!(gate(&m, 0, cut + 4_000), P10LinkGate::LeaseSettling);
    let open = settled(again);
    tick_through(&mut m, cut + 4_500, open);
    assert_eq!(gate(&m, 0, open), P10LinkGate::Open);
    // A hub (no gateway member) keeps no settle time: it needs no lease.
    assert_eq!(m.nodes[1].hub_lease_since, None);
}

/// Without a `p10` table nobody may link.
#[test]
fn without_a_p10_table_nobody_may_link() {
    let m = mesh_with(|_| {});
    for i in 0..3 {
        assert_eq!(gate(&m, i, 5_000), P10LinkGate::NoGateway, "node {i}");
    }
}

/// The handoff fence: the new gateway may not link while the old one has not reported (by a usable beacon's
/// frontier) that it holds the moving config; the old one may still, by its own view. Once its beacons come through
/// with a frontier past the config, the new gateway may link and the old one may not, never both at once.
#[test]
fn the_new_gateway_waits_for_the_old_one_to_apply_the_move() {
    let mut m = moved_while_cut_off();
    tick_through(&mut m, 5_500, 6_500);
    assert_eq!(gate(&m, 1, 6_500), P10LinkGate::Handoff);
    assert_eq!(gate(&m, 0, 6_500), P10LinkGate::Open, "hub1 still believes");
    m.blocked.clear();
    let mut opened = None;
    for ms in (7_000..=10_000).step_by(500) {
        m.tick_all(ms);
        assert!(
            !(m.nodes[0].p10_may_link(t(ms)) && m.nodes[1].p10_may_link(t(ms))),
            "both may link at {ms}"
        );
        if opened.is_none() && gate(&m, 1, ms) == P10LinkGate::Open {
            opened = Some(ms);
        }
    }
    assert!(opened.is_some(), "hub2 opened");
    assert_eq!(gate(&m, 0, 10_000), P10LinkGate::OtherGateway);
    // hub1 and hub3 both report config 2 on hub2's side: hub2 lifted the fence (`P10HandoffDone`).
    assert_eq!(fences(&m, 1), []);
}

/// The fence is passed once a `Partition` leaves the old gateway out of a side that keeps every other hub, and each
/// of those hubs has reported the move applied: none of them can confirm the old gateway under the old config, and
/// by then its lease has lapsed. That evidence is lasting, so hub2 lifts the fence.
#[test]
fn a_partition_cutting_off_the_old_gateway_passes_the_fence() {
    let mut m = moved_while_cut_off();
    m.allow_close = true;
    let mut opened = None;
    for ms in (5_500..=15_000).step_by(500) {
        m.tick_all(ms);
        if gate(&m, 1, ms) == P10LinkGate::Open {
            opened = Some(ms);
            break;
        }
        assert_eq!(gate(&m, 1, ms), P10LinkGate::Handoff, "at {ms}");
    }
    let ms = opened.expect("hub2 opened");
    assert_eq!(
        m.nodes[1].state().side,
        Some([2, 3].into_iter().map(ServerId).collect())
    );
    assert_eq!(gate(&m, 0, ms), P10LinkGate::NoHub, "hub1 closed before");
    tick_through(&mut m, ms + 500, ms + 2_000);
    assert_eq!(fences(&m, 1), []);
    assert_eq!(fences(&m, 2), []);
}

/// A `ServerRestarted` of the old gateway moves the fence on to its new incarnation, which has to apply the move as
/// the old one had to: the new gateway waits for it, then links.
#[test]
fn a_restart_of_the_old_gateway_moves_the_fence_to_its_new_incarnation() {
    let mut m = moved_while_cut_off();
    m.allow_close = true;
    m.disconnect(0, 1);
    m.disconnect(0, 2);
    let mut cfg = NodeConfig::with_defaults("hub1", ServerId(1), network(3));
    pinned(&mut cfg);
    m.nodes[0] = Node::new(cfg, Incarnation(201), t(5_200)).0;
    m.blocked.clear();
    m.now_ms = 5_200;
    m.connect(0, 1);
    m.connect(0, 2);
    m.run();
    let mut moved = false;
    for ms in (5_500..=8_000).step_by(500) {
        m.tick_all(ms);
        let fence = m.nodes[1]
            .state()
            .p10
            .previous_gateways
            .get(&ServerId(1))
            .copied();
        if fence.is_some_and(|(incarnation, _)| incarnation > Incarnation(101)) {
            moved = true;
            break;
        }
    }
    assert!(moved, "{:?}", m.nodes[1].state().p10.previous_gateways);
    assert!(m.nodes[1].state().restarted.contains_key(&ServerId(1)));
    // hub2 opens once the new incarnation reports a frontier past the move from its branch (or a partition lifts
    // the fence), never while hub1 could link.
    let mut opened = None;
    for ms in (8_500..=20_000).step_by(500) {
        m.tick_all(ms);
        assert!(
            !(m.nodes[0].p10_may_link(t(ms)) && m.nodes[1].p10_may_link(t(ms))),
            "both may link at {ms}"
        );
        if gate(&m, 1, ms) == P10LinkGate::Open {
            opened = Some(ms);
            break;
        }
    }
    let ms = opened.expect("hub2 opened");
    assert_eq!(gate(&m, 0, ms), P10LinkGate::OtherGateway);
}

/// [`moved_while_cut_off`], then config 3 moves the link on from hub2 to hub3 before hub1 has seen config 2: hub3
/// holds a fence on each old gateway, hub1 (config 2) and hub2 (config 3).
fn moved_twice_while_cut_off() -> Mesh {
    let mut m = moved_while_cut_off();
    move_link(&mut m, 1, 5_200, 3, "hub3", "hub2");
    assert!(m.nodes[0].is_p10_gateway(), "hub1 has seen neither config");
    assert_eq!(fences(&m, 2), [ServerId(1), ServerId(2)]);
    m
}

/// Two moves in quick succession while hub1, the first old gateway, falls behind: it hears the mesh (so its hub lease
/// holds and it may keep its link) but gets no events, so it applies neither config. hub2 applies config 3 at once.
/// The new gateway, hub3, waits for both old gateways: it may not link while hub1 may. Once hub1 gets the events (it
/// relinks), hub3 links, and at no instant may two gateways link.
#[test]
fn two_moves_in_quick_succession_fence_both_old_gateways() {
    let mut m = settled_border();
    m.deaf.insert(0);
    move_to_hub2(&mut m, 5_100);
    move_link(&mut m, 1, 5_200, 3, "hub3", "hub2");
    assert_eq!(fences(&m, 2), [ServerId(1), ServerId(2)]);
    let one_at_most = |m: &Mesh, ms: u64| {
        let may: Vec<usize> = (0..3).filter(|&i| m.nodes[i].p10_may_link(t(ms))).collect();
        assert!(may.len() <= 1, "{may:?} may link at {ms}");
    };
    for ms in (5_500..=10_000).step_by(500) {
        m.tick_all(ms);
        one_at_most(&m, ms);
        assert_eq!(
            gate(&m, 0, ms),
            P10LinkGate::Open,
            "at {ms}: hub1 still believes"
        );
        assert_eq!(gate(&m, 1, ms), P10LinkGate::OtherGateway, "at {ms}");
        assert_eq!(gate(&m, 2, ms), P10LinkGate::Handoff, "at {ms}");
    }
    // hub1 relinks: the Hello replay brings the events it missed.
    m.deaf.clear();
    m.allow_close = true;
    for hub in [1, 2] {
        m.disconnect(0, hub);
        m.connect(0, hub);
    }
    m.run();
    let mut opened = None;
    for ms in (10_500..=20_000).step_by(500) {
        m.tick_all(ms);
        one_at_most(&m, ms);
        if gate(&m, 2, ms) == P10LinkGate::Open {
            opened = Some(ms);
            break;
        }
    }
    let ms = opened.expect("hub3 opened");
    assert_eq!(gate(&m, 0, ms), P10LinkGate::OtherGateway);
}

/// Two moves in quick succession with the first old gateway isolated: once the `Partition` cuts hub1 off, its fence
/// is passed by hub2 (the only other hub of config 3) having applied config 2; hub2's own fence is passed when it
/// reports config 3. hub3 links then, never while hub1 may. hub3 lifts hub1's fence (cut off, and hub2, the only
/// other hub, reports the move); hub2's stays, as hub1, a hub of config 3, is outside the side and has not reported
/// config 3.
#[test]
fn a_partition_passes_the_fence_of_the_gateway_it_cuts_off() {
    let mut m = moved_twice_while_cut_off();
    m.allow_close = true;
    let mut opened = None;
    for ms in (5_500..=15_000).step_by(500) {
        m.tick_all(ms);
        assert!(
            !(m.nodes[0].p10_may_link(t(ms)) && m.nodes[2].p10_may_link(t(ms))),
            "both may link at {ms}"
        );
        if gate(&m, 2, ms) == P10LinkGate::Open {
            opened = Some(ms);
            break;
        }
        assert_eq!(gate(&m, 2, ms), P10LinkGate::Handoff, "at {ms}");
    }
    let ms = opened.expect("hub3 opened");
    tick_through(&mut m, ms + 500, ms + 2_000);
    assert_eq!(fences(&m, 2), [ServerId(2)]);
    assert_eq!(
        m.nodes[2].state().side,
        Some([2, 3].into_iter().map(ServerId).collect())
    );
    assert_eq!(gate(&m, 0, ms), P10LinkGate::NoHub, "hub1 closed before");
}

/// A move on the whole mesh, then ticks until no node holds a fence: hub1 and hub3 report config 2 on hub2's
/// side, so hub2 lifts the fence on hub1 (`P10HandoffDone`), once. Returns the mesh and the time it was lifted
/// everywhere, with hub2's gate open then.
fn moved_and_lifted() -> (Mesh, u64) {
    let mut m = settled_border();
    move_to_hub2(&mut m, 5_100);
    assert_eq!(fences(&m, 1), [ServerId(1)]);
    let mut lifted = None;
    for ms in (5_500..=10_000).step_by(500) {
        m.tick_all(ms);
        if (0..3).all(|i| fences(&m, i).is_empty()) {
            lifted = Some(ms);
            break;
        }
    }
    let ms = lifted.expect("the fence lifted on every node");
    assert_eq!(gate(&m, 1, ms), P10LinkGate::Open);
    let done = m.nodes[1]
        .log
        .events_after(Stamp::ZERO)
        .iter()
        .filter(|e| matches!(e.payload, Payload::P10HandoffDone { .. }))
        .count();
    assert_eq!(done, 1, "submitted once");
    (m, ms)
}

/// A lifted fence stays lifted: a later split that cuts the old gateway off, and its restart, leave the new gateway's
/// gate open at every instant (with the fence kept, the gate would wait for evidence from the new branch, and
/// for the restarted incarnation).
#[test]
fn a_lifted_fence_keeps_the_gate_open_across_a_split_and_a_restart() {
    let (mut m, from) = moved_and_lifted();
    m.allow_close = true;
    m.block(0, 1);
    m.block(0, 2);
    let open_through = |m: &mut Mesh, from: u64, to: u64| {
        for ms in (from..=to).step_by(500) {
            m.tick_all(ms);
            for at in [ms, ms + 250] {
                assert_eq!(gate(m, 1, at), P10LinkGate::Open, "at {at}");
            }
        }
    };
    open_through(&mut m, from + 500, from + 10_000);
    assert_eq!(
        m.nodes[1].state().side,
        Some([2, 3].into_iter().map(ServerId).collect())
    );
    assert_eq!(fences(&m, 1), []);
    // hub1 restarts and rejoins (its idle links may have closed already).
    for hub in [1, 2] {
        if m.wiring.iter().any(|(&(x, _), &(y, _))| (x, y) == (0, hub)) {
            m.disconnect(0, hub);
        }
    }
    let mut cfg = NodeConfig::with_defaults("hub1", ServerId(1), network(3));
    pinned(&mut cfg);
    let at = from + 10_100;
    m.nodes[0] = Node::new(cfg, Incarnation(at + 100), t(at)).0;
    m.blocked.clear();
    m.now_ms = at;
    m.connect(0, 1);
    m.connect(0, 2);
    m.run();
    open_through(&mut m, from + 10_500, from + 20_000);
    assert!(m.nodes[1].state().restarted.contains_key(&ServerId(1)));
    assert_eq!(fences(&m, 1), []);
    assert_eq!(gate(&m, 0, from + 20_000), P10LinkGate::OtherGateway);
}

/// A gateway that just started does not link before it holds every event stamped before its start: its state may
/// predate a config that moved the link away while it was down.
#[test]
fn a_new_incarnation_catches_up_before_it_links() {
    let mut m = settled_border();
    let gate_now = gate(&m, 0, 5_000);
    assert_eq!(gate_now, P10LinkGate::Open);
    // hub1's incarnation (101) is far below the wall clock: give it one above its frontier.
    let mut cfg = NodeConfig::with_defaults("hub1", ServerId(1), network(3));
    pinned(&mut cfg);
    m.allow_close = true;
    m.disconnect(0, 1);
    m.disconnect(0, 2);
    let start = t(5_200).wall_ms;
    m.nodes[0] = Node::new(cfg, Incarnation(start), t(5_200)).0;
    m.now_ms = 5_200;
    m.connect(0, 1);
    m.connect(0, 2);
    m.run();
    m.tick_all(5_250);
    let early = gate(&m, 0, 5_250);
    assert!(
        matches!(early, P10LinkGate::CatchingUp | P10LinkGate::NoHub),
        "{early:?}"
    );
    tick_through(&mut m, 5_500, 8_000);
    assert_eq!(gate(&m, 0, 8_000), P10LinkGate::Open);
}
