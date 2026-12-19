//! On the node: checkpoints and pruning, snapshot join, the mesh section and the idle back-off of the
//! beacon digests (split-semantics.md Addendum B).

use ircu3_core::event::SideRef;
use ircu3_core::netconfig;

use super::*;

/// Every pair of `0..n`.
fn full_edges(n: usize) -> Vec<(usize, usize)> {
    let mut edges = Vec::new();
    for a in 0..n {
        for b in a + 1..n {
            edges.push((a, b));
        }
    }
    edges
}

/// `n` nodes on `edges` (config edited by `edit`), ticked past the settle window.
fn mesh_on(n: u32, edges: &[(usize, usize)], edit: impl Fn(&mut NodeConfig)) -> Mesh {
    let mut m = Mesh::new_with(n, edges, edit);
    m.run();
    let mut ms = 500;
    while ms <= 2_500 {
        m.tick_all(ms);
        ms += 500;
    }
    m
}

impl Mesh {
    /// Ticks every node every 500 ms after `now_ms` until `to_ms`; before each tick, `per_tick` probes on rotating
    /// live nodes of `writers`.
    fn traffic(&mut self, to_ms: u64, writers: &[usize], per_tick: u64, req: &mut u64) {
        let mut at = self.now_ms - self.now_ms % 500 + 500;
        while at <= to_ms {
            self.now_ms = at;
            for k in 0..per_tick {
                *req += 1;
                let w = writers[(*req as usize + k as usize) % writers.len()];
                self.inject_op(w, *req, InjectOp::Probe { value: *req }, at);
                self.run();
            }
            self.tick_all(at);
            at += 500;
        }
    }

    /// Crash of node `i`: its links go down on the other ends; it is gone until `restart`.
    fn crash(&mut self, i: usize) -> BTreeSet<usize> {
        let peers: BTreeSet<usize> = self
            .wiring
            .iter()
            .filter(|&(&(x, _), _)| x == i)
            .map(|(_, &(y, _))| y)
            .collect();
        for &p in &peers {
            self.disconnect(i, p);
        }
        peers
    }

    /// Starts node `i` again as incarnation `inc`, Joining, linked to `peers`.
    fn restart(&mut self, i: usize, inc: u64, peers: &BTreeSet<usize>) {
        let cfg = self.nodes[i].cfg.clone();
        self.nodes[i] = Node::new(cfg, Incarnation(inc), t(self.now_ms)).0;
        for &p in peers {
            self.connect(i, p);
        }
        self.run();
    }

    /// Ticks only the nodes in `alive` every 500 ms after `now_ms` until `to_ms`.
    fn ticks_of(&mut self, alive: &[usize], to_ms: u64) {
        let mut at = self.now_ms - self.now_ms % 500 + 500;
        while at <= to_ms {
            self.now_ms = at;
            for &i in alive {
                let out = tick(&mut self.nodes[i], at);
                self.absorb(i, out);
            }
            self.run();
            at += 500;
        }
    }
}

fn held_total(n: &Node) -> u64 {
    let f = n.footprint();
    f.log_len + f.archive_len + f.aside_len + f.pending + f.msgbuf + f.blobs
}

fn checkpoints(n: &Node) -> Vec<&Event> {
    n.own
        .created
        .iter()
        .filter(|e| matches!(&e.payload, Payload::Merge { sides } if sides.len() == 1))
        .collect()
}

#[test]
fn the_leader_checkpoints_and_memory_stays_bounded_whatever_the_uptime() {
    let mut m = mesh_on(3, &full_edges(3), |c| c.checkpoint_interval_ms = 5_000);
    let mut req = 0;
    let mut peaks = Vec::new();
    // Four windows of 15 s, 6 probes a second: 90 new events per window.
    for window in 1..=4u64 {
        let end = m.now_ms + 15_000;
        let mut peak = 0;
        while m.now_ms < end {
            let to = m.now_ms + 1_000;
            m.traffic(to, &[0, 1, 2], 3, &mut req);
            peak = peak.max(m.nodes.iter().map(held_total).max().unwrap_or(0));
        }
        peaks.push(peak);
        assert!(
            checkpoints(&m.nodes[0]).len() as u64 >= 2 * window,
            "window {window}: {} checkpoints",
            checkpoints(&m.nodes[0]).len()
        );
    }
    // Only the leader (hub1, the lowest server) checkpoints; everyone applies them.
    for (i, n) in m.nodes.iter().enumerate() {
        let c = n.snapshot().counters;
        if i > 0 {
            assert_eq!(c.checkpoints_emitted, 0, "node {i}");
        }
        assert!(c.merges_applied >= 8, "node {i}: {c:?}");
        assert_eq!(
            (c.base_conflicts, c.adoptions, c.snapshots_loaded),
            (0, 0, 0)
        );
        assert!(!n.log.history_complete(), "node {i}: pruned");
        assert!(!n.log.horizon().is_empty(), "node {i}");
        assert_eq!(
            n.snapshot().pruned,
            BTreeMap::new(),
            "node {i}: nothing needed is pruned"
        );
    }
    // Constant: the peak of every window is bounded by about two intervals of traffic (30 events each), and it
    // does not grow with uptime (total traffic: 360 events).
    assert!(peaks.iter().all(|&p| p <= 120), "peaks {peaks:?}");
    m.tick_all(m.now_ms + 500);
    m.assert_converged();
    assert_eq!(m.nodes[0].state().probes.len() as u64, req);
}

#[test]
fn a_node_restarting_behind_the_prune_horizon_joins_by_snapshot() {
    let mut m = mesh_on(3, &full_edges(3), |c| c.checkpoint_interval_ms = 3_000);
    let mut req = 0;
    let to = m.now_ms + 12_000;
    m.traffic(to, &[0, 1, 2], 2, &mut req);
    assert!(!m.nodes[0].log.horizon().is_empty(), "hub1 pruned");
    // hub3 crashes and restarts at once (no partition): the peers cannot replay its history any more.
    let peers = m.crash(2);
    m.restart(2, 5_000, &peers);
    let snap = m.nodes[2].snapshot();
    assert_eq!(snap.phase, Phase::Ready, "joined");
    assert_eq!(snap.counters.snapshot_joins, 1);
    assert_eq!(
        (snap.counters.adoptions, snap.counters.snapshots_loaded),
        (0, 0)
    );
    let to = m.now_ms + 6_000;
    m.traffic(to, &[0, 1, 2], 2, &mut req);
    m.assert_converged();
    let hub3 = m.nodes[2].origin();
    assert!(
        m.nodes[0].state().probes.iter().any(|(o, _)| *o == hub3),
        "hub3 writes reach hub1"
    );
    assert_eq!(m.nodes[0].state().probes.len() as u64, req);
}

/// A member that could not link within `join_grace_ms` (an external member started before the signed config adding
/// it) becomes Ready on its own genesis. Linked later to a pruned network, it would stay there for good (its own
/// state, never in the others' branch side): it goes back to joining and joins by snapshot.
#[test]
fn a_genesis_by_grace_linked_to_a_pruned_network_joins_it_by_snapshot() {
    let mut m = mesh_on(3, &full_edges(3), |c| c.checkpoint_interval_ms = 3_000);
    let mut req = 0;
    let to = m.now_ms + 12_000;
    m.traffic(to, &[0, 1], 2, &mut req);
    assert!(!m.nodes[0].log.horizon().is_empty(), "hub1 pruned");
    let peers = m.crash(2);
    // Started again with no member linking to it: its JoinGrace fires, Ready on its own genesis.
    let cfg = m.nodes[2].cfg.clone();
    let (mut n, _) = Node::new(cfg, Incarnation(5_000), t(m.now_ms));
    n.handle(
        t(m.now_ms + 2_000),
        Input::TimerFired {
            timer: TimerId::JoinGrace,
        },
    );
    assert_eq!(n.phase, Phase::Ready);
    m.nodes[2] = n;
    m.now_ms += 3_000;
    for &p in &peers {
        m.connect(2, p);
    }
    m.run();
    let snap = m.nodes[2].snapshot();
    assert_eq!(snap.phase, Phase::Ready, "joined");
    assert_eq!(snap.counters.genesis_rejoins, 1);
    assert_eq!(snap.counters.snapshot_joins, 1);
    let to = m.now_ms + 6_000;
    m.traffic(to, &[0, 1, 2], 2, &mut req);
    m.assert_converged();
    let hub3 = m.nodes[2].origin();
    assert!(
        m.nodes[0].state().probes.iter().any(|(o, _)| *o == hub3),
        "hub3 writes reach hub1"
    );
}

/// Sim scenario `kill_leaf_under_load_then_restart` (no heal): hub3, linked to hub2 only, restarts and
/// partitions alone before it relinks. Its new incarnation's events are foreign on the others' branch, so they were
/// never applied at hub1, which has no link to hub3 either: hub1 never took that incarnation's beacons, never saw
/// hub3 reachable, and as the leader never merged. An event held as foreign counts for the incarnation now.
#[test]
fn a_restarted_server_alone_on_its_branch_is_heard_through_its_foreign_events() {
    let mut m = mesh_on(3, &[(0, 1), (1, 2)], |_| {});
    let mut req = 0;
    let to = m.now_ms + 2_000;
    m.traffic(to, &[0, 1, 2], 1, &mut req);
    m.crash(2);
    let to = m.now_ms + 6_000;
    m.ticks_of(&[0, 1], to);
    assert_eq!(
        m.nodes[0].branch_side(),
        Some(&BTreeSet::from([ServerId(1), ServerId(2)]))
    );
    // hub3 rejoins through hub2 without writing, then is cut off again and partitions alone.
    m.restart(2, 20_000, &BTreeSet::from([1]));
    let to = m.now_ms + 3_000;
    m.ticks_of(&[0, 1, 2], to);
    assert_eq!(m.nodes[2].phase(), Phase::Ready);
    m.disconnect(2, 1);
    let to = m.now_ms + 8_000;
    m.traffic(to, &[0, 1, 2], 1, &mut req);
    assert_eq!(
        m.nodes[2].branch_side(),
        Some(&BTreeSet::from([ServerId(3)])),
        "hub3 partitioned alone"
    );
    m.connect(2, 1);
    m.run();
    let to = m.now_ms + 15_000;
    m.traffic(to, &[0, 1, 2], 1, &mut req);
    assert!(
        m.nodes[0].liveness.reachable().contains(&ServerId(3)),
        "hub1 hears hub3"
    );
    assert_eq!(m.nodes[0].snapshot().counters.merges_emitted, 1);
    m.assert_converged();
}

/// hub3 is down long enough to be partitioned away; the rest checkpoint on their own branch. Restarted, hub3 joins
/// that branch by snapshot from outside its side; the leader's next checkpoint takes it in at once.
#[test]
fn a_node_joined_by_snapshot_from_outside_the_side_is_taken_in_by_a_checkpoint() {
    let mut m = mesh_on(3, &full_edges(3), |c| c.checkpoint_interval_ms = 4_000);
    let mut req = 0;
    let peers = m.crash(2);
    let to = m.now_ms + 16_000;
    while m.now_ms < to {
        let at = m.now_ms - m.now_ms % 500 + 500;
        req += 1;
        m.inject_op(0, req, InjectOp::Probe { value: req }, at);
        m.run();
        m.ticks_of(&[0, 1], at);
    }
    assert_eq!(
        m.nodes[0].branch_side(),
        Some(&BTreeSet::from([ServerId(1), ServerId(2)]))
    );
    assert!(checkpoints(&m.nodes[0]).len() >= 2);
    m.restart(2, 9_000, &peers);
    assert_eq!(m.nodes[2].snapshot().counters.snapshot_joins, 1);
    assert_eq!(m.nodes[2].branch(), m.nodes[0].branch());
    let grown_from = checkpoints(&m.nodes[0]).len();
    let to = m.now_ms + 4_000;
    m.traffic(to, &[0, 1, 2], 1, &mut req);
    assert!(
        checkpoints(&m.nodes[0]).len() > grown_from,
        "growth checkpoint"
    );
    for (i, n) in m.nodes.iter().enumerate() {
        assert_eq!(
            n.branch_side(),
            Some(&BTreeSet::from([ServerId(1), ServerId(2), ServerId(3)])),
            "node {i}"
        );
        assert_eq!(n.visible().len(), 3, "node {i}");
    }
    m.assert_converged();
    assert_eq!(m.nodes[0].state().probes.len() as u64, req);
}

#[test]
fn one_node_describes_every_server_through_the_digests() {
    // hub1 - hub2 - hub3: hub1 hears hub3 only through hub2.
    let mut m = Mesh::new(3, &[(0, 1), (1, 2)]);
    m.run();
    for ms in [500, 1_000, 1_500] {
        m.tick_all(ms);
    }
    let mesh = m.nodes[0].snapshot().mesh;
    assert_eq!(mesh.len(), 3);
    let hub3 = mesh.iter().find(|s| s.server == ServerId(3)).expect("hub3");
    let own = m.nodes[2].snapshot().mesh;
    let hub3_own = own.iter().find(|s| s.server == ServerId(3)).expect("self");
    assert!(hub3.reachable);
    assert_eq!(hub3.incarnation, Some(m.nodes[2].origin().incarnation));
    assert_eq!(hub3.links, hub3_own.links);
    assert_eq!(
        hub3.links,
        Some(vec![crate::frame::PeerLink {
            peer: ServerId(2),
            established: true
        }])
    );
    assert_eq!(hub3.hears, Some(vec![ServerId(1), ServerId(2)]));
    assert_eq!(hub3.state, hub3_own.state, "same state digest");
    assert_eq!(hub3.heard_ms_ago, Some(0));
    // hub3 goes silent: still described, unreachable, with its last known links.
    m.block(1, 2);
    for ms in [2_000, 2_500, 3_000, 3_500, 4_000, 4_500] {
        m.tick_all(ms);
    }
    let mesh = m.nodes[0].snapshot().mesh;
    let hub3 = mesh.iter().find(|s| s.server == ServerId(3)).expect("hub3");
    assert!(!hub3.reachable);
    assert_eq!(hub3.heard_ms_ago, Some(3_000));
    assert_eq!(hub3.links.as_ref().map(Vec::len), Some(1));
}

#[test]
fn idle_nodes_back_off_and_stay_reachable_and_activity_wakes_them() {
    let mut m = Mesh::new_with(3, &full_edges(3), |c| c.beacon_idle_after_ms = 10_000);
    m.run();
    // The interval hub1 announces with a tick at `ms`.
    let beacon_gap = |m: &mut Mesh, ms: u64| {
        let out = tick(&mut m.nodes[0], ms);
        m.absorb(0, out);
        m.run();
        m.nodes[0].beacon_interval_ms
    };
    // Quiet from the start: after 10 s every node beacons every 2 s.
    // From 13 s on every node beacons every 2 s.
    let mut ms = 500;
    while ms <= 13_000 {
        m.tick_all(ms);
        ms += 500;
    }
    assert_eq!(beacon_gap(&mut m, 13_500), 2_000);
    let mut at = 13_500;
    while at < 30_000 {
        at += 2_000;
        m.tick_all(at);
        for i in 0..3 {
            assert_eq!(m.reachable(i), vec![1, 2, 3], "node {i} at {at}");
        }
    }
    assert!(
        at > 12_000 + 4 * 2_000,
        "longer than an unstretched timeout"
    );
    let mesh = m.nodes[1].snapshot().mesh;
    assert!(
        mesh.iter().all(|s| s.interval_ms == Some(2_000)),
        "{mesh:?}"
    );
    // An event ends it: the next tick comes within a heartbeat.
    m.now_ms = at + 100;
    let out = m.nodes[0].handle(
        t(at + 100),
        Input::Inject {
            request: RequestId(1),
            op: InjectOp::Probe { value: 7 },
        },
    );
    let timers = beacon_timers(&out);
    assert_eq!(timers, vec![(at + 600) * 1_000_000], "pulled in");
    m.absorb(0, out);
    m.run();
    assert_eq!(beacon_gap(&mut m, at + 600), 500);
}

#[test]
fn a_silent_server_is_unreachable_within_the_stretched_timeout() {
    let mut m = Mesh::new_with(3, &full_edges(3), |c| c.beacon_idle_after_ms = 10_000);
    m.allow_close = true;
    m.run();
    let mut ms = 500;
    while ms <= 14_000 {
        m.tick_all(ms);
        ms += 500;
    }
    // hub3 announced 2 s beacons: it vanishes after at most 4 × 2 s of silence.
    m.block(0, 2);
    m.block(1, 2);
    let mut at = 14_000;
    while m.reachable(0).contains(&3) {
        at += 500;
        m.now_ms = at;
        let out = tick(&mut m.nodes[0], at);
        m.absorb(0, out);
        let out = tick(&mut m.nodes[1], at);
        m.absorb(1, out);
        m.run();
        assert!(at <= 14_000 + 8_000 + 2_000, "still reachable at {at}");
    }
}

// ---- Trust in the config chain ----

const ADMIN: [u8; 32] = [7; 32];
const EVIL: [u8; 32] = [42; 32];

/// A mesh of three hubs pinning `ADMIN`'s key, with `ADMIN`'s first config proposed at hub1 and applied everywhere.
/// The leader never checkpoints on its own here, so the attacker's checkpoint is the only one.
fn admin_mesh() -> Mesh {
    let mut m = mesh_on(3, &full_edges(3), |c| {
        c.admin_key = Some(netconfig::public_key(&ADMIN));
        c.checkpoint_interval_ms = 1 << 40;
    });
    let v1 = network(3).to_net_config(1, netconfig::public_key(&ADMIN));
    let at = m.now_ms + 500;
    let out = m.nodes[0].handle(
        t(at),
        Input::ProposeNetworkConfig {
            request: RequestId(1),
            signature: v1.sign(&ADMIN),
            config: v1.clone(),
            expect_head: None,
        },
    );
    m.absorb(0, out);
    m.run();
    m.tick_all(at + 500);
    for (i, n) in m.nodes.iter().enumerate() {
        assert_eq!(n.state().network, Some(v1.clone()), "node {i}");
    }
    m
}

/// The admin's chain with a root self-signed by the attacker's key (its name ground to sort after the admin's root)
/// and a `Merged` entry over both that makes the attacker's root the stronger tip (finding 1).
fn with_foreign_root(
    chain: &[netconfig::ChainEntry],
) -> (Vec<netconfig::ChainEntry>, netconfig::NetConfig) {
    use netconfig::{ChainEntry, MergeParent, SignedNetConfig};
    let root = chain[0].clone();
    let tip = chain.last().expect("a chain").clone();
    let mut rogue = network(3).to_net_config(1, netconfig::public_key(&EVIL));
    rogue.members[2].votes = 60_000;
    let (foreign, rogue) = (0u32..)
        .map(|n| {
            let mut c = rogue.clone();
            c.name = format!("testnet{n}");
            let e = ChainEntry::Signed {
                parent: None,
                signed: SignedNetConfig {
                    signature: c.sign(&EVIL),
                    config: c.clone(),
                    votes: 3,
                },
                quorum: None,
            };
            (e, c)
        })
        .find(|(e, _)| e.id() > root.id())
        .expect("a name that sorts after the admin's root");
    let mut parents = vec![
        MergeParent {
            tip: tip.id(),
            side: BTreeSet::from([ServerId(1)]),
        },
        MergeParent {
            tip: foreign.id(),
            side: BTreeSet::from([ServerId(3)]),
        },
    ];
    parents.sort_by_key(|p| p.tip);
    let version = tip.version().max(1) + 1;
    let mut out = chain.to_vec();
    out.push(foreign);
    out.push(ChainEntry::Merged { parents, version });
    out.sort_by_key(|e| (e.version(), e.id()));
    (out, netconfig::NetConfig { version, ..rogue })
}

/// The admin's chain with an unsigned entry on top that hands the config to the attacker's key (finding 2).
fn with_forged_entry(
    chain: &[netconfig::ChainEntry],
) -> (Vec<netconfig::ChainEntry>, netconfig::NetConfig) {
    let tip = chain.last().expect("a chain");
    let forged = network(3).to_net_config(tip.version() + 1, netconfig::public_key(&EVIL));
    let mut out = chain.to_vec();
    out.push(netconfig::ChainEntry::Signed {
        parent: Some(tip.id()),
        signed: netconfig::SignedNetConfig {
            config: forged.clone(),
            signature: vec![0; 64],
            votes: 3,
        },
        quorum: None,
    });
    (out, forged)
}

/// A compromised member (hub3) emits a checkpoint, a one-side `Merge` (nothing makes it the leader's or ties it to a
/// heal), naming a side state of its own making: its state with the config chain replaced. It serves that side state
/// to whoever fetches it, as the real code serves any blob it holds. Every node fetches it, and the Merge is inert:
/// the admin's config stays, nobody halts, the network converges, and a later admin config still applies. Before the
/// fix the foreign-root chain was adopted (the attacker's admin key and members in effect everywhere) and the forged
/// entry halted every node for good ("network config chain does not verify").
#[test]
fn a_member_checkpoint_with_a_forged_side_state_is_inert() {
    type Forge = fn(&[netconfig::ChainEntry]) -> (Vec<netconfig::ChainEntry>, netconfig::NetConfig);
    let cases: [(&str, Forge); 2] = [
        ("foreign root", with_foreign_root),
        ("forged entry", with_forged_entry),
    ];
    for (name, forge) in cases {
        let mut m = admin_mesh();
        let v1 = m.nodes[0].state().network.clone().expect("v1");
        let attacker = &mut m.nodes[2];
        let mut state = attacker.state().clone();
        let (chain, rogue) = forge(&state.network_chain);
        state.network_chain = chain;
        state.network = Some(rogue.clone());
        let blob = SideState { state };
        let hash = blob.hash();
        let side_ref = SideRef {
            side: m.ids.iter().copied().collect(),
            cut: attacker.log.applied_seq_vector(),
            max_stamp: attacker.log.max_stamp(),
            hash,
        };
        attacker.blob_archive.insert(hash, blob);
        attacker.now = t(m.now_ms + 100);
        assert!(
            attacker.create_event(
                Payload::Merge {
                    sides: vec![side_ref]
                },
                None,
                None
            ),
            "{name}"
        );
        let out = std::mem::take(&mut attacker.out);
        m.absorb(2, out);
        m.run();
        let mut at = m.now_ms + 500;
        let end = m.now_ms + 5_000;
        while at <= end {
            m.tick_all(at);
            at += 500;
        }
        for (i, n) in m.nodes.iter().enumerate() {
            assert!(
                n.halted.is_none(),
                "{name}: node {i} halted: {:?}",
                n.halted
            );
            assert_ne!(n.state().network, Some(rogue.clone()), "{name}: node {i}");
            assert_eq!(n.state().network, Some(v1.clone()), "{name}: node {i}");
            assert!(n.side_state(&hash).is_some(), "{name}: node {i} fetched it");
            assert_eq!(n.snapshot().counters.merges_applied, 1, "{name}: node {i}");
            assert!(n.log.blob_stall().is_none(), "{name}: node {i} stalled");
        }
        m.assert_converged();
        // The admin still changes the config.
        let v2 = network(3).to_net_config(2, netconfig::public_key(&ADMIN));
        at += 500;
        let out = m.nodes[1].handle(
            t(at),
            Input::ProposeNetworkConfig {
                request: RequestId(2),
                signature: v2.sign(&ADMIN),
                config: v2.clone(),
                expect_head: None,
            },
        );
        m.absorb(1, out);
        m.run();
        m.tick_all(at + 500);
        m.tick_all(at + 1_000);
        for (i, n) in m.nodes.iter().enumerate() {
            assert_eq!(n.state().network, Some(v2.clone()), "{name}: node {i}");
            assert!(n.halted.is_none(), "{name}: node {i}");
        }
        m.assert_converged();
    }
}

/// A joining peer whose Hello from this node predates the pruning asks for history this node no longer holds: the
/// link is closed, so its next Hello carries the prune horizon and it joins by snapshot. A ready peer, or a joining
/// one whose Hello already named the horizon, is served what there is, as before.
#[test]
fn a_joining_peer_asking_below_the_prune_horizon_gets_a_fresh_link() {
    let mut m = mesh_on(3, &full_edges(3), |c| c.checkpoint_interval_ms = 3_000);
    let mut req = 0;
    let to = m.now_ms + 12_000;
    m.traffic(to, &[0, 1, 2], 2, &mut req);
    let now = m.now_ms;
    let n = &mut m.nodes[0];
    let (&origin, &top) = n.log.horizon().iter().next().expect("hub1 pruned");
    let ask = Frame::ReplayRequest(ReplayRequest {
        origin,
        from_seq: 1,
        to_seq: top,
    });
    let closed = |out: &[Output], link: u64| {
        out.iter()
            .any(|o| matches!(o, Output::Close { link: l, .. } if *l == LinkId(link)))
    };
    // (link, peer ready, this node's Hello on the link predates the pruning, closed)
    for (link, ready, stale, close) in [
        (70, true, true, false),
        (71, false, false, false),
        (72, false, true, true),
    ] {
        n.up_with_preamble(t(now), LinkId(link), ServerId(3));
        let hello = Hello {
            ready,
            ..peer_hello(3)
        };
        n.handle(t(now), bytes(link, &Frame::Hello(hello)));
        if stale {
            n.links
                .get_mut(&LinkId(link))
                .expect("link")
                .told_pruned
                .clear();
        }
        let out = n.handle(t(now), bytes(link, &ask));
        assert_eq!(closed(&out, link), close, "link {link}");
    }
}
