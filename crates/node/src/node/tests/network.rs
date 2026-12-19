//! Signed network config: the effective network, proposals, removal.

use ircu3_core::netconfig::{self, NetConfig};

use crate::io::ExpectHead;

use super::*;

const SECRET: [u8; 32] = [7; 32];
const OTHER: [u8; 32] = [9; 32];

/// hub1-hub3 fully meshed plus leaf4 (id 4) on hub1.
fn leaf_net() -> NetworkConfig {
    let mut net = network(3);
    net.members.push(Member {
        name: "leaf4".into(),
        id: ServerId(4),
        role: Role::Leaf,
        address: Some("leaf4:7000".into()),
        cert_sha256: vec!["0".repeat(64)],
        key_sha256: Vec::new(),
        votes: None,
        client_address: None,
    });
    net.links.push(LinkSpec {
        a: "hub1".into(),
        b: "leaf4".into(),
    });
    net
}

/// `leaf_net` as a signable config of `version`, administered by `SECRET`.
fn full(version: u64) -> NetConfig {
    leaf_net().to_net_config(version, netconfig::public_key(&SECRET))
}

/// `full(version)` without leaf4.
fn without_leaf(version: u64) -> NetConfig {
    let mut c = full(version);
    c.members.retain(|m| m.id != ServerId(4));
    c.links.retain(|l| l.b != "leaf4");
    c
}

fn propose(n: &mut Node, ms: u64, req: u64, config: &NetConfig, secret: &[u8; 32]) -> Vec<Output> {
    n.handle(
        t(ms),
        Input::ProposeNetworkConfig {
            request: RequestId(req),
            config: config.clone(),
            signature: config.sign(secret),
            expect_head: None,
        },
    )
}

fn refusal(out: &[Output]) -> Option<String> {
    match out {
        [Output::Refused { reason, .. }] => Some(reason.clone()),
        _ => None,
    }
}

fn tick_range(m: &mut Mesh, from: u64, to: u64) {
    let mut ms = from;
    while ms <= to {
        m.tick_all(ms);
        ms += 500;
    }
}

/// Ticks only the nodes in `alive` every 500 ms from `from` through `to`.
fn tick_alive(m: &mut Mesh, alive: &[usize], from: u64, to: u64) {
    let mut ms = from;
    while ms <= to {
        m.now_ms = ms;
        for &i in alive {
            let out = tick(&mut m.nodes[i], ms);
            m.absorb(i, out);
        }
        m.run();
        ms += 500;
    }
}

/// `leaf_net` meshed (hub triangle, leaf4 on hub1), ticked to 3 s.
fn leaf_mesh() -> Mesh {
    let mut m = Mesh::with_network(&leaf_net(), &[(0, 1), (1, 2), (0, 2), (0, 3)], pin);
    m.run();
    tick_range(&mut m, 500, 3_000);
    m
}

/// A single-member network, Ready.
fn single() -> Node {
    single_with(pin)
}

fn single_with(edit: impl FnOnce(&mut NodeConfig)) -> Node {
    let mut n = node_with(1, 1, edit);
    tick(&mut n, 2_500);
    n
}

/// Pins `SECRET`'s public key as the network admin key. The derived quorum and config reconciliation are covered by
/// core's `quorum.rs`/`config_merge.rs` and the split tests.
fn pin(c: &mut NodeConfig) {
    c.admin_key = Some(netconfig::public_key(&SECRET));
}

/// An event of `origin(s)` at `seq`, stamped `wall_ms` (counter 0).
fn event_of(s: u32, seq: u64, wall_ms: u64, payload: Payload) -> Event {
    Event {
        origin: origin(s),
        seq,
        stamp: stamp_of(s, wall_ms, 0),
        session: None,
        payload,
    }
}

fn config_event(s: u32, seq: u64, wall_ms: u64, config: &NetConfig, secret: &[u8; 32]) -> Event {
    event_of(
        s,
        seq,
        wall_ms,
        Payload::NetworkConfig {
            config: config.clone(),
            signature: config.sign(secret),
            votes: 0,
        },
    )
}

fn single_config(version: u64) -> NetConfig {
    network(1).to_net_config(version, netconfig::public_key(&SECRET))
}

fn created_payloads(out: &[Output]) -> Vec<(Option<RequestId>, Payload)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Created { request, event, .. } => Some((*request, event.payload.clone())),
            _ => None,
        })
        .collect()
}

fn network_changes(out: &[Output]) -> Vec<NetworkConfig> {
    out.iter()
        .filter_map(|o| match o {
            Output::NetworkChanged { config } => Some(config.clone()),
            _ => None,
        })
        .collect()
}

// ---- Refusals ----

#[test]
fn propose_refused_when_not_ready() {
    let cfg = NodeConfig::with_defaults("hub1", ServerId(1), network(1));
    let (mut n, _) = Node::new(cfg, Incarnation(101), t(0));
    let out = propose(&mut n, 1, 1, &single_config(1), &SECRET);
    assert_eq!(refusal(&out).as_deref(), Some("not ready"));
}

#[test]
fn propose_refused_when_halted() {
    let mut n = single();
    n.halted = Some("test".into());
    let out = propose(&mut n, 3_000, 1, &single_config(1), &SECRET);
    assert_eq!(refusal(&out).as_deref(), Some("halted: test"));
}

#[test]
fn propose_refused_when_excluded() {
    let mut n = single();
    let ex = Event {
        origin: origin(2),
        seq: 1,
        stamp: stamp_of(2, T0 + 1, 0),
        session: None,
        payload: Payload::Exclude {
            origin: n.me,
            cutoff_seq: 0,
            votes: 1,
            lowest_hub: ServerId(1),
        },
    };
    n.log.insert(ex);
    let out = propose(&mut n, 3_000, 1, &single_config(1), &SECRET);
    assert_eq!(refusal(&out).as_deref(), Some("excluded"));
}

/// A lone hub Ready by `JoinGrace` before its first beacon tick (a join grace shorter than the heartbeat) holds the
/// majority at once: it reaches itself, so a proposal is not refused with "no majority".
#[test]
fn a_lone_hub_ready_before_its_first_tick_has_the_majority() {
    let mut n = node_with(1, 1, |c| {
        pin(c);
        c.join_grace_ms = 100;
    });
    let out = n.handle(
        t(100),
        Input::TimerFired {
            timer: TimerId::JoinGrace,
        },
    );
    assert_eq!(out, vec![]);
    assert_eq!(n.phase, Phase::Ready);
    assert!(n.majority());
    let out = propose(&mut n, 150, 1, &single_config(1), &SECRET);
    assert_eq!(refusal(&out), None, "{out:?}");
    assert!(
        created_payloads(&out)
            .iter()
            .any(|(r, p)| *r == Some(RequestId(1)) && matches!(p, Payload::NetworkConfig { .. })),
        "{out:?}"
    );
}

#[test]
fn propose_refused_on_minority_side() {
    // hub1 alone in a three-hub network.
    let mut n = node(1, 3);
    tick(&mut n, 3_000);
    assert!(!n.majority());
    let config = network(3).to_net_config(1, netconfig::public_key(&SECRET));
    let out = propose(&mut n, 3_000, 1, &config, &SECRET);
    assert_eq!(refusal(&out).as_deref(), Some("no majority"));
}

#[test]
fn propose_refused_with_bad_signature() {
    let mut n = single();
    // First use: the config's own key must have signed it.
    let out = propose(&mut n, 3_000, 1, &single_config(1), &OTHER);
    assert_eq!(refusal(&out).as_deref(), Some("bad signature"));
    let c = single_config(1);
    let out = n.handle(
        t(3_000),
        Input::ProposeNetworkConfig {
            request: RequestId(2),
            config: c,
            signature: vec![1, 2, 3],
            expect_head: None,
        },
    );
    assert_eq!(refusal(&out).as_deref(), Some("bad signature"));
    assert_eq!(n.state().network, None);
}

#[test]
fn propose_refused_when_not_newer() {
    let mut n = single();
    let out = propose(&mut n, 3_000, 1, &single_config(1), &SECRET);
    assert_eq!(refusal(&out), None);
    let out = propose(&mut n, 3_000, 1, &single_config(2), &SECRET);
    assert_eq!(refusal(&out), None);
    for version in [1, 2] {
        let out = propose(&mut n, 3_000, 2, &single_config(version), &SECRET);
        assert_eq!(refusal(&out).as_deref(), Some("not newer"), "v{version}");
    }
    assert_eq!(n.state().network, Some(single_config(2)));
}

#[test]
fn propose_refused_when_malformed() {
    let mut n = single();
    let mut c = full(1);
    c.members.reverse();
    let out = propose(&mut n, 3_000, 1, &c, &SECRET);
    assert_eq!(
        refusal(&out).as_deref(),
        Some("invalid config: members not sorted by unique id")
    );
    let mut c = single_config(1);
    c.members[0].cert_sha256 = vec!["x".into()];
    let out = propose(&mut n, 3_000, 2, &c, &SECRET);
    assert_eq!(
        refusal(&out).as_deref(),
        Some("invalid config: cert_sha256 is not 64 lowercase hex digits")
    );
    assert_eq!(n.state().network, None);
}

// ---- Compare-and-swap (`expect_head`) ----

fn propose_expecting(
    n: &mut Node,
    req: u64,
    config: &NetConfig,
    expect_head: Option<ExpectHead>,
) -> Vec<Output> {
    n.handle(
        t(3_000),
        Input::ProposeNetworkConfig {
            request: RequestId(req),
            config: config.clone(),
            signature: config.sign(&SECRET),
            expect_head,
        },
    )
}

fn head(n: &Node) -> Option<netconfig::EntryId> {
    netconfig::chain_head_id(&n.state().network_chain)
}

#[test]
fn propose_with_the_current_head_is_accepted() {
    let mut n = single();
    let out = propose_expecting(&mut n, 1, &single_config(1), Some(ExpectHead::NoConfig));
    assert_eq!(refusal(&out), None, "{out:?}");
    let v1 = head(&n).expect("v1 applied");
    let out = propose_expecting(&mut n, 2, &single_config(2), Some(ExpectHead::Entry(v1)));
    assert_eq!(refusal(&out), None, "{out:?}");
    assert_eq!(n.state().network, Some(single_config(2)));
    assert_ne!(head(&n), Some(v1));
}

/// Two proposals made against the same head: the first moves the head, so the second is refused as stale and
/// creates nothing, although it is newer and well signed.
#[test]
fn a_second_proposal_from_the_same_base_is_stale() {
    let mut n = single();
    propose_expecting(&mut n, 1, &single_config(1), None);
    let base = head(&n).expect("v1 applied");
    let out = propose_expecting(&mut n, 2, &single_config(2), Some(ExpectHead::Entry(base)));
    assert_eq!(refusal(&out), None, "{out:?}");
    let out = propose_expecting(&mut n, 3, &single_config(3), Some(ExpectHead::Entry(base)));
    assert_eq!(refusal(&out).as_deref(), Some("stale"));
    assert!(created_payloads(&out).is_empty());
    assert_eq!(n.state().network, Some(single_config(2)));
    // Without a precondition the same config is taken.
    let out = propose_expecting(&mut n, 4, &single_config(3), None);
    assert_eq!(refusal(&out), None, "{out:?}");
}

/// `NoConfig` holds only while no config is applied; an entry id never holds on an empty chain.
#[test]
fn no_config_expectation_holds_only_on_an_empty_chain() {
    let mut n = single();
    let other = netconfig::EntryId([3; 32]);
    let out = propose_expecting(&mut n, 1, &single_config(1), Some(ExpectHead::Entry(other)));
    assert_eq!(refusal(&out).as_deref(), Some("stale"));
    assert_eq!(n.state().network, None);
    propose_expecting(&mut n, 2, &single_config(1), Some(ExpectHead::NoConfig));
    assert_eq!(n.state().network, Some(single_config(1)));
    let out = propose_expecting(&mut n, 3, &single_config(2), Some(ExpectHead::NoConfig));
    assert_eq!(refusal(&out).as_deref(), Some("stale"));
    assert_eq!(n.state().network, Some(single_config(1)));
}

/// The node's own refusals come first: a node that may not propose at all says so rather than "stale".
#[test]
fn stale_is_checked_after_readiness_and_majority() {
    let mut n = node(1, 3);
    tick(&mut n, 3_000);
    let config = network(3).to_net_config(1, netconfig::public_key(&SECRET));
    let stale = Some(ExpectHead::Entry(netconfig::EntryId([3; 32])));
    let out = propose_expecting(&mut n, 1, &config, stale);
    assert_eq!(refusal(&out).as_deref(), Some("no majority"));
}

// ---- First-use pin ----

#[test]
fn first_config_with_pinned_key_is_accepted() {
    let mut n = single();
    let out = propose(&mut n, 3_000, 1, &single_config(1), &SECRET);
    assert_eq!(refusal(&out), None);
    assert_eq!(n.state().network, Some(single_config(1)));
    assert!(n.halted.is_none());
}

#[test]
fn first_config_with_other_key_is_refused() {
    let mut n = single();
    let mut c = single_config(1);
    c.admin_key = netconfig::public_key(&OTHER);
    let out = propose(&mut n, 3_000, 1, &c, &OTHER);
    assert_eq!(refusal(&out).as_deref(), Some("admin key mismatch"));
    assert_eq!(n.state().network, None);
}

#[test]
fn first_config_refused_without_pinned_key() {
    let mut n = single_with(|_| {});
    let out = propose(&mut n, 3_000, 1, &single_config(1), &SECRET);
    assert_eq!(refusal(&out).as_deref(), Some("no admin key configured"));
    assert_eq!(n.state().network, None);
}

#[test]
fn first_config_takes_any_version_from_1() {
    let mut n = single();
    let out = propose(&mut n, 3_000, 1, &single_config(0), &SECRET);
    assert_eq!(
        refusal(&out).as_deref(),
        Some("first config must be version 1 or above")
    );
    // A version stamped with the signing time, as `ircd network sign` sets it.
    let out = propose(&mut n, 3_000, 2, &single_config(1_765_000_000_000), &SECRET);
    assert_eq!(refusal(&out), None);
    assert_eq!(
        n.state().network.as_ref().map(|c| c.version),
        Some(1_765_000_000_000)
    );
}

/// M3: a first config under another key is a no-op in `apply` (the genesis `admin_root` is
/// the pinned key), the same on every node: nothing to adopt, nothing to halt on. Before, the
/// core applied it and every pinned node halted for good.
#[test]
fn applied_first_config_with_unpinned_key_is_a_no_op() {
    let mut n = single();
    let mut rogue = network(2).to_net_config(1, netconfig::public_key(&OTHER));
    rogue.name = "rogue".into();
    n.log.insert(config_event(2, 1, T0 + 2_600, &rogue, &OTHER));
    let out = tick(&mut n, 3_000);
    assert_eq!(n.state().network, None);
    assert!(n.halted.is_none());
    assert_eq!(n.network(), &network(1));
    assert_eq!(network_changes(&out), vec![]);
    // A later config of the same unpinned chain is a no-op too; the pinned key still starts
    // the chain.
    let mut next = rogue.clone();
    next.version = 2;
    let mut ev = config_event(2, 2, T0 + 2_700, &next, &OTHER);
    if let Payload::NetworkConfig { votes, .. } = &mut ev.payload {
        *votes = 2;
    }
    n.log.insert(ev);
    tick(&mut n, 3_500);
    assert_eq!(n.state().network, None);
    n.log
        .insert(config_event(2, 3, T0 + 3_800, &single_config(1), &SECRET));
    let out = tick(&mut n, 4_000);
    assert_eq!(n.state().network, Some(single_config(1)));
    assert_eq!(
        network_changes(&out),
        vec![NetworkConfig::from(&single_config(1))]
    );
    assert!(n.halted.is_none());
}

#[test]
fn no_config_applies_when_no_key_is_pinned() {
    let mut n = single_with(|_| {});
    n.log
        .insert(config_event(2, 1, T0 + 2_600, &single_config(1), &SECRET));
    tick(&mut n, 3_000);
    assert_eq!(n.state().network, None);
    assert!(n.halted.is_none());
    assert_eq!(n.network(), &network(1));
}

/// `network(1)` as a v1 config of another chain, administered by `OTHER`.
fn rogue_config() -> NetConfig {
    let mut rogue = network(1).to_net_config(1, netconfig::public_key(&OTHER));
    rogue.name = "rogue".into();
    rogue
}

/// A v1 config of another key ordered before the pinned v1 used to swap the chain on rewind
/// and halt the node; now it is a no-op in `apply`, so the rewind lands on the same state.
#[test]
fn config_of_another_chain_ordered_before_is_a_no_op() {
    let mut n = single();
    n.log
        .insert(config_event(2, 1, T0 + 2_600, &single_config(1), &SECRET));
    tick(&mut n, 3_000);
    assert_eq!(n.network(), &NetworkConfig::from(&single_config(1)));
    n.log
        .insert(config_event(3, 1, T0 + 2_550, &rogue_config(), &OTHER));
    // OTHER's v2 too, at a higher version (the gap the version check once left open).
    let mut ev = config_event(
        3,
        2,
        T0 + 2_560,
        &network(3).to_net_config(2, netconfig::public_key(&OTHER)),
        &OTHER,
    );
    if let Payload::NetworkConfig { votes, .. } = &mut ev.payload {
        *votes = 2;
    }
    n.log.insert(ev);
    let out = tick(&mut n, 3_500);
    assert_eq!(n.state().network, Some(single_config(1)));
    assert!(n.halted.is_none());
    assert_eq!(n.network(), &NetworkConfig::from(&single_config(1)));
    assert_eq!(network_changes(&out), vec![]);
}

/// The backstop stays: a state whose chain is rooted at another key (only reachable through a
/// log that did not start from this node's genesis) halts instead of being adopted.
#[test]
fn state_rooted_at_another_key_still_halts() {
    let mut n = single();
    let st = State::genesis(Some(netconfig::public_key(&OTHER)));
    let mut foreign = Log::new(st);
    foreign.insert(config_event(2, 1, T0 + 2_600, &rogue_config(), &OTHER));
    assert_eq!(foreign.state().network, Some(rogue_config()));
    n.log = foreign;
    let out = tick(&mut n, 3_000);
    assert_eq!(
        n.halted.as_deref(),
        Some("network config signed by unpinned key")
    );
    assert_eq!(n.network(), &network(1));
    assert_eq!(network_changes(&out), vec![]);
}

/// L2: the effective config going down a version outside a rewind or a rebuild is counted
/// (`network_downgrades`); a rewind that un-applies a config is not.
#[test]
fn network_downgrade_outside_a_rewind_is_counted() {
    let mut n = single();
    // Configs of hub1 and hub2, from hub2.
    let pair = |v| network(2).to_net_config(v, netconfig::public_key(&SECRET));
    let v1 = config_event(2, 1, T0 + 2_600, &pair(1), &SECRET);
    n.log.insert(v1.clone());
    let mut v2 = config_event(2, 2, T0 + 2_700, &pair(2), &SECRET);
    if let Payload::NetworkConfig { votes, .. } = &mut v2.payload {
        *votes = 2;
    }
    n.log.insert(v2);
    tick(&mut n, 3_000);
    assert_eq!(n.state().network, Some(pair(2)));
    let st = State::genesis(Some(netconfig::public_key(&SECRET)));
    let mut older = Log::new(st);
    older.insert(v1);
    n.log = older;
    tick(&mut n, 3_500);
    assert_eq!(n.state().network, Some(pair(1)));
    assert_eq!(n.snapshot().counters.network_downgrades, 1);
}

#[test]
fn admin_key_rotation_with_newer_version_is_adopted() {
    let mut n = single();
    n.log
        .insert(config_event(2, 1, T0 + 2_600, &single_config(1), &SECRET));
    tick(&mut n, 3_000);
    let mut rotated = single_config(2);
    rotated.admin_key = netconfig::public_key(&OTHER);
    let out = propose(&mut n, 3_100, 1, &rotated, &SECRET);
    assert_eq!(refusal(&out), None);
    tick(&mut n, 3_500);
    assert_eq!(n.state().network, Some(rotated.clone()));
    assert!(n.halted.is_none());
    assert_eq!(n.network(), &NetworkConfig::from(&rotated));
}

// ---- Rewind and own removal ----

#[test]
fn rewind_unapplies_config_restores_network_and_member_may_link_again() {
    let cfg = {
        let mut c = NodeConfig::with_defaults("hub1", ServerId(1), leaf_net());
        pin(&mut c);
        c
    };
    let mut n = genesis(Node::new(cfg, Incarnation(101), t(0)).0);
    n.up_with_preamble(t(1), LinkId(40), ServerId(4));
    n.log.insert(event_of(
        2,
        1,
        T0 + 1,
        Payload::ActivateRules { version: 3 },
    ));
    n.log
        .insert(config_event(2, 2, T0 + 10, &without_leaf(1), &SECRET));
    let out = tick(&mut n, 100);
    assert_eq!(n.state().network, Some(without_leaf(1)));
    assert_eq!(
        closes(&out),
        vec![(LinkId(40), "removed from network".into())]
    );
    assert_eq!(
        network_changes(&out),
        vec![NetworkConfig::from(&without_leaf(1))]
    );
    // An earlier Exclude of origin(2) at cutoff 1 quarantines the config event: rewound away.
    n.log.insert(event_of(
        3,
        1,
        T0 + 5,
        Payload::Exclude {
            origin: origin(2),
            cutoff_seq: 1,
            votes: 2,
            lowest_hub: ServerId(1),
        },
    ));
    let out = tick(&mut n, 200);
    assert_eq!(n.state().network, None);
    assert_eq!(network_changes(&out), vec![leaf_net()]);
    assert_eq!(n.network(), &leaf_net());
    assert!(n.halted.is_none());
    assert_eq!(n.snapshot().counters.network_downgrades, 0, "a rewind");
    let out = n.up_with_preamble(t(201), LinkId(41), ServerId(4));
    assert_eq!(closes(&out), vec![]);
}

#[test]
fn own_server_removed_halts_node() {
    let mut n = single();
    let only_hub2 = {
        let mut c = network(2).to_net_config(1, netconfig::public_key(&SECRET));
        c.members.retain(|m| m.id == ServerId(2));
        c.links.clear();
        c
    };
    n.log
        .insert(config_event(2, 1, T0 + 2_600, &only_hub2, &SECRET));
    let out = tick(&mut n, 3_000);
    assert_eq!(n.halted.as_deref(), Some("removed from network"));
    assert_eq!(network_changes(&out), vec![NetworkConfig::from(&only_hub2)]);
    let out = propose(&mut n, 3_000, 1, &single_config(2), &SECRET);
    assert_eq!(
        refusal(&out).as_deref(),
        Some("halted: removed from network")
    );
}

/// hub2 joining (not Ready, pinned) on a log holding a ready hub1's events; returns it and the next free seq of
/// hub1's origin.
fn joining_hub2() -> (Node, u64) {
    let events = single().audit(0).events;
    let mut cfg = NodeConfig::with_defaults("hub2", ServerId(2), network(2));
    pin(&mut cfg);
    let (mut n, _) = Node::new(cfg, Incarnation(102), t(0));
    let next = events.len() as u64 + 1;
    for e in events {
        n.log.insert(e);
    }
    tick(&mut n, 2_550);
    assert_eq!(n.phase, Phase::Joining);
    (n, next)
}

fn join_grace(n: &mut Node, ms: u64) -> Vec<Output> {
    n.handle(
        t(ms),
        Input::TimerFired {
            timer: TimerId::JoinGrace,
        },
    )
}

#[test]
fn joining_member_added_by_a_later_config_does_not_halt() {
    // v1 leaves hub2 out, v2 adds it; a joining hub2 applies them in separate calls.
    let (mut n, seq) = joining_hub2();
    let v1 = single_config(1);
    let v2 = network(2).to_net_config(2, netconfig::public_key(&SECRET));
    n.log.insert(config_event(1, seq, T0 + 2_600, &v1, &SECRET));
    let out = tick(&mut n, 2_700);
    assert_eq!(network_changes(&out), vec![NetworkConfig::from(&v1)]);
    assert_eq!(
        n.halted, None,
        "absent from an intermediate config while joining"
    );
    // hub1 holds v1's only vote.
    let v2_event = event_of(
        1,
        seq + 1,
        T0 + 2_800,
        Payload::NetworkConfig {
            config: v2.clone(),
            signature: v2.sign(&SECRET),
            votes: 1,
        },
    );
    n.log.insert(v2_event);
    let out = tick(&mut n, 2_900);
    assert_eq!(network_changes(&out), vec![NetworkConfig::from(&v2)]);
    join_grace(&mut n, 3_000);
    assert_eq!(n.phase, Phase::Ready);
    assert_eq!(n.halted, None);
    assert!(n.network().member_by_id(ServerId(2)).is_some());
    let out = tick(&mut n, 3_500);
    assert_eq!(n.halted, None, "{out:?}");
}

#[test]
fn joining_node_left_out_of_the_latest_config_halts_once_ready() {
    let (mut n, seq) = joining_hub2();
    n.log
        .insert(config_event(1, seq, T0 + 2_600, &single_config(1), &SECRET));
    tick(&mut n, 2_700);
    assert_eq!(n.halted, None);
    join_grace(&mut n, 3_000);
    assert_eq!(n.halted.as_deref(), Some("removed from network"));
}

#[test]
fn propose_signed_by_new_key_after_first_use_is_refused() {
    let mut n = single();
    propose(&mut n, 3_000, 1, &single_config(1), &SECRET);
    let mut c = single_config(2);
    c.admin_key = netconfig::public_key(&OTHER);
    let out = propose(&mut n, 3_000, 2, &c, &OTHER);
    assert_eq!(refusal(&out).as_deref(), Some("bad signature"));
}

// ---- Accepted proposals ----

#[test]
fn accepted_propose_creates_event_and_switches_effective_network() {
    let mut n = single();
    assert_eq!(n.network(), &network(1));
    let mut c = single_config(1);
    c.name = "renamed".into();
    let out = propose(&mut n, 3_000, 7, &c, &SECRET);
    let created = created_payloads(&out);
    assert_eq!(created.len(), 1, "{out:?}");
    assert_eq!(created[0].0, Some(RequestId(7)));
    match &created[0].1 {
        Payload::NetworkConfig {
            config,
            signature,
            votes,
        } => {
            assert_eq!(config, &c);
            assert_eq!(signature, &c.sign(&SECRET));
            assert_eq!(*votes, 1);
        }
        other => panic!("expected NetworkConfig, got {other:?}"),
    }
    assert_eq!(n.state().network, Some(c.clone()));
    assert_eq!(n.network().name, "renamed");
    assert_eq!(network_changes(&out), vec![NetworkConfig::from(&c)]);
    // StateChanged reports the insert, after NetworkChanged.
    assert!(matches!(out.last(), Some(Output::StateChanged { .. })));
}

#[test]
fn accepted_propose_excludes_removed_member_and_closes_its_link() {
    let mut m = leaf_mesh();
    m.allow_close = true;
    m.inject_op(3, 1, InjectOp::Probe { value: 4 }, 3_050);
    m.run();
    let leaf = m.nodes[3].origin();
    let contig = m.nodes[0].delivery.contig(leaf);
    assert_eq!(contig, 1);
    let out = propose(&mut m.nodes[0], 3_100, 1, &without_leaf(1), &SECRET);
    let created = created_payloads(&out);
    assert_eq!(created.len(), 2, "{created:?}");
    assert!(matches!(
        created[0].1,
        Payload::NetworkConfig { votes: 3, .. }
    ));
    assert_eq!(
        created[1],
        (
            None,
            Payload::Exclude {
                origin: leaf,
                cutoff_seq: contig,
                votes: 3,
                lowest_hub: ServerId(1),
            }
        )
    );
    let closed = closes(&out);
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].1, "removed from network");
    assert_eq!(network_changes(&out).len(), 1);
    m.absorb(0, out);
    m.run();
    for i in 0..3 {
        let n = &m.nodes[i];
        assert_eq!(n.state().network, Some(without_leaf(1)), "node {i}");
        assert!(n.network().member_by_id(ServerId(4)).is_none(), "node {i}");
        assert!(n.state().excluded.contains_key(&leaf), "node {i}");
        assert_eq!(m.net_changes[i].len(), 1, "node {i}");
    }
    assert_eq!(m.nodes[1].state(), m.nodes[0].state());
    assert_eq!(m.nodes[2].state(), m.nodes[0].state());
    // leaf4 cannot link up again.
    let out = m.nodes[0].up_with_preamble(t(3_200), LinkId(9_999), ServerId(4));
    assert_eq!(closes(&out), vec![(LinkId(9_999), "unknown server".into())]);
}

#[test]
fn removed_members_users_are_removed_everywhere() {
    let mut m = leaf_mesh();
    m.allow_close = true;
    m.inject_op(3, 1, connect(4, "leafy"), 3_050);
    m.inject_op(1, 1, connect(2, "hubby"), 3_050);
    m.run();
    for n in &m.nodes {
        assert_eq!(n.state().users.len(), 2);
    }
    let out = propose(&mut m.nodes[0], 3_100, 2, &without_leaf(1), &SECRET);
    m.absorb(0, out);
    m.run();
    for (i, n) in m.nodes.iter().take(3).enumerate() {
        let st = n.state();
        assert!(!st.users.contains_key(&sid(4)), "node {i}");
        assert!(st.users.contains_key(&sid(2)), "node {i}");
    }
}

#[test]
fn removed_members_events_after_cutoff_stay_unplaced() {
    let mut m = leaf_mesh();
    m.allow_close = true;
    // leaf4 is cut off; what it creates from now on reaches no one.
    m.block(0, 3);
    let late = created_event(&inject(&mut m.nodes[3], 1, InjectOp::Probe { value: 44 }));
    let leaf = m.nodes[3].origin();
    let out = propose(&mut m.nodes[0], 3_100, 1, &without_leaf(1), &SECRET);
    m.absorb(0, out);
    m.run();
    let cutoff = m.nodes[1].state().excluded[&leaf].cutoff_seq;
    assert!(late.seq > cutoff);
    // A peer that has not applied the removal yet relays the late event to hub2: it is taken
    // (leaf4 was a member), not a protocol violation, and quarantined behind the cutoff.
    let link = m
        .wiring
        .iter()
        .find(|&(&(x, _), &(y, _))| x == 1 && y == 0)
        .map(|(&(_, l), _)| l)
        .expect("hub2-hub1 link");
    let out = m.nodes[1].handle(t(3_200), bytes(link.0, &Frame::Event(late.clone())));
    assert_eq!(closes(&out), vec![]);
    let snap = m.nodes[1].snapshot();
    assert!(snap.unplaced.contains_key(&leaf), "{:?}", snap.unplaced);
    assert!(!snap.state.probes.contains(&(leaf, 44)));
}

#[test]
fn removed_members_beacons_are_dropped_without_closing() {
    let mut m = leaf_mesh();
    m.allow_close = true;
    m.block(0, 3);
    let leaf_out = tick(&mut m.nodes[3], 3_000);
    let beacon = sent_frames(&leaf_out)
        .into_values()
        .flatten()
        .find(|f| matches!(f, Frame::Digest(_)))
        .expect("leaf4 beacons on its link");
    let out = propose(&mut m.nodes[0], 3_100, 1, &without_leaf(1), &SECRET);
    m.absorb(0, out);
    m.run();
    let link = m
        .wiring
        .iter()
        .find(|&(&(x, _), &(y, _))| x == 1 && y == 0)
        .map(|(&(_, l), _)| l)
        .expect("hub2-hub1 link");
    let Frame::Digest(d) = beacon else {
        unreachable!()
    };
    let mut b = d.entries[0].beacon.clone();
    b.beacon_no += 100;
    let out = m.nodes[1].handle(t(3_200), bytes(link.0, &Frame::Digest(Digest::from(b))));
    assert_eq!(closes(&out), vec![]);
    assert!(sent_frames(&out).is_empty(), "not forwarded");
    tick_alive(&mut m, &[0, 1, 2], 3_500, 6_000);
    assert!(!m.reachable(1).contains(&4));
}

#[test]
fn event_from_server_never_a_member_still_closes_link() {
    let mut m = leaf_mesh();
    m.allow_close = true;
    let out = propose(&mut m.nodes[0], 3_100, 1, &full(1), &SECRET);
    m.absorb(0, out);
    m.run();
    assert_eq!(m.nodes[1].state().network, Some(full(1)));
    let link = m
        .wiring
        .iter()
        .find(|&(&(x, _), &(y, _))| x == 1 && y == 0)
        .map(|(&(_, l), _)| l)
        .expect("hub2-hub1 link");
    let out = m.nodes[1].handle(t(3_200), bytes(link.0, &Frame::Event(probe_event(9, 1, 1))));
    assert_eq!(closes(&out), vec![(link, "unknown origin".into())]);
}

#[test]
fn ready_node_without_a_signed_config_keeps_its_link_on_frames_of_a_server_it_does_not_know() {
    // Ready on the unsigned start-up network.toml with an admin key pinned: the file may predate a signed config
    // adding hub9 (a node Ready by `JoinGrace` on its own genesis learns that config only from the heal that merges
    // it in, over these links). The frames are dropped and counted, the link kept.
    let mut m = leaf_mesh();
    m.allow_close = true;
    assert_eq!(m.nodes[1].state().network, None);
    assert_eq!(m.nodes[1].phase(), Phase::Ready);
    let link = m
        .wiring
        .iter()
        .find(|&(&(x, _), &(y, _))| x == 1 && y == 0)
        .map(|(&(_, l), _)| l)
        .expect("hub2-hub1 link");
    let out = m.nodes[1].handle(t(3_200), bytes(link.0, &Frame::Event(probe_event(9, 1, 1))));
    assert_eq!(closes(&out), vec![]);
    let mut b = peer_beacon(2, 1, 0);
    b.origin.server = ServerId(9);
    b.hlc.server = ServerId(9);
    b.frontier = b.hlc;
    let out = m.nodes[1].handle(t(3_210), bytes(link.0, &Frame::Digest(Digest::from(b))));
    assert_eq!(closes(&out), vec![]);
    let snap = m.nodes[1].snapshot();
    assert_eq!(snap.counters.unknown_origin_dropped, 2);
    assert!(snap.state.probes.is_empty());
    assert!(snap.links.iter().any(|l| l.link == link));
    // Once a signed config is applied, a server it does not list is a protocol violation again.
    let out = propose(&mut m.nodes[0], 3_300, 1, &full(1), &SECRET);
    m.absorb(0, out);
    m.run();
    assert_eq!(m.nodes[1].state().network, Some(full(1)));
    let out = m.nodes[1].handle(t(3_400), bytes(link.0, &Frame::Event(probe_event(9, 1, 1))));
    assert_eq!(closes(&out), vec![(link, "unknown origin".into())]);
}

#[test]
fn killed_leaf_removed_by_majority_and_hubs_converge() {
    let mut m = leaf_mesh();
    m.allow_close = true;
    m.inject_op(3, 1, connect(4, "leafy"), 3_050);
    m.run();
    // leaf4 dies.
    m.disconnect(0, 3);
    tick_alive(&mut m, &[0, 1, 2], 3_500, 7_000);
    assert!(m.nodes[0].majority());
    let out = propose(&mut m.nodes[0], 7_000, 1, &without_leaf(1), &SECRET);
    assert_eq!(refusal(&out), None);
    m.absorb(0, out);
    m.run();
    tick_alive(&mut m, &[0, 1, 2], 7_500, 12_000);
    let first = m.nodes[0].snapshot();
    for (i, n) in m.nodes.iter().take(3).enumerate() {
        let snap = n.snapshot();
        assert_eq!(snap.state_hash, first.state_hash, "node {i}");
        assert_eq!(snap.state.network, Some(without_leaf(1)), "node {i}");
        assert!(snap.state.users.is_empty(), "node {i}");
        assert_eq!(n.network().members.len(), 3, "node {i}");
        assert!(n.majority(), "node {i}");
    }
}

#[test]
fn second_change_needs_majority_of_applied_config() {
    // After the first config, its votes decide: a leaf given 5 votes outweighs the hubs.
    let mut m = leaf_mesh();
    m.allow_close = true;
    let mut heavy = full(1);
    heavy
        .members
        .iter_mut()
        .filter(|mb| mb.id == ServerId(4))
        .for_each(|mb| mb.votes = 5);
    let out = propose(&mut m.nodes[0], 3_100, 1, &heavy, &SECRET);
    assert_eq!(refusal(&out), None);
    m.absorb(0, out);
    m.run();
    assert_eq!(m.nodes[1].network().total_votes(), 8);
    // leaf4 dies; the hubs hold 3 of 8 votes.
    m.disconnect(0, 3);
    tick_alive(&mut m, &[0, 1, 2], 3_500, 7_000);
    assert!(!m.nodes[1].majority());
    let out = propose(&mut m.nodes[1], 7_000, 2, &without_leaf(2), &SECRET);
    assert_eq!(refusal(&out).as_deref(), Some("no majority"));
}

#[test]
fn node_serde_roundtrip_keeps_effective_network() {
    let mut n = single();
    let mut c = single_config(1);
    c.name = "renamed".into();
    propose(&mut n, 3_000, 1, &c, &SECRET);
    let bin = ircu3_core::encoding::encode(&n);
    let back: Node = ircu3_core::encoding::decode(&bin).expect("decode");
    assert_eq!(back.network().name, "renamed");
    assert_eq!(back.state().network, Some(c));
}
