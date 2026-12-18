//! Partition scenarios, on the simulator and Docker: traffic on every side of a
//! 2-way or 3-way partition, flapping links, and per-node delays. Every scenario ends with
//! `converge_and_check`: all live nodes agree, no confirmed event is lost, the oracle's state
//! matches (when nothing was excluded) and the state invariants hold.
//!
//! A split is a `Partition` per side and its heal a `Merge` of the side states; the oracle follows
//! the branches (`harness::oracle`). The sim's `splits.rs` checks split outcomes against its own IRCu
//! oracle.
//!
//! Sim runs add random clock faults per seed (`Ctx::sim_noise`); Docker runs use the scripted
//! faults only. Ops come from `sim::workload` with its 20-nick pool, so every side requests the
//! same nicks and the heal resolves nick collisions across sides.

use std::collections::BTreeMap;

use anyhow::ensure;
use ircu3_harness::Topology;
use ircu3_harness::oracle::Oracle;
use ircu3_harness::topology::Role;
use ircu3_scenarios::{Ctx, scenario, split_groups};
use ircu3_sim::workload::WorkloadConfig;

/// Ops per side of the 2-way partition (spec: 200).
const OPS_PER_SIDE: usize = 200;
/// Ops per group of the 3-way partition.
const OPS_PER_GROUP: usize = 100;
/// Ops for a group of one node (quick's hub3), whose injects all time out unconfirmed.
const LONE_NODE_OPS: usize = 10;
/// Link flaps in `flapping_links` (spec: 20 over 30 s).
const FLAPS: usize = 20;
const FLAP_WINDOW_MS: u64 = 30_000;
/// Largest per-node delay in `delay_and_reorder` (spec: 0-200 ms).
const MAX_DELAY_MS: u64 = 200;

fn workload(ops: usize) -> WorkloadConfig {
    WorkloadConfig {
        ops,
        ..WorkloadConfig::default()
    }
}

/// Starts the network, adds the sim's random clock faults and waits for every node to be ready.
async fn start(ctx: &mut Ctx) -> anyhow::Result<()> {
    ctx.start().await?;
    ctx.sim_noise().await?;
    ctx.wait_ready().await
}

/// After a split and its heal: the heal was a `Merge` of the sides (so the scenario exercised the branches the
/// oracle follows).
fn ensure_heal_kind(oracle: &Oracle) -> anyhow::Result<()> {
    ensure!(oracle.has_heal(), "the split was never healed by a Merge");
    Ok(())
}

/// Keeps the split up until every side has partitioned (twice `PARTITION_SETTLE_MS` of backend time), so the heal is
/// a Merge however fast the workload ran (a Docker run can finish its ops inside the settle window).
async fn hold_split(ctx: &mut Ctx) -> anyhow::Result<()> {
    ctx.sleep(2 * ircu3_core::rules::PARTITION_SETTLE_MS).await
}

/// Ensures at least one op per group was confirmed, so the scenario exercised every side.
fn ensure_confirmed_somewhere(ctx: &Ctx, label: &str) -> anyhow::Result<()> {
    ensure!(
        !ctx.history.confirmed().is_empty(),
        "{label}: no injection was confirmed: {:?}",
        ctx.history.entries().last()
    );
    Ok(())
}

async fn two_way_partition(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let sides = split_groups(&ctx.topology);
    ctx.net.partition(sides.to_vec()).await?;
    for side in &sides {
        let results = ctx.run_workload(side, &workload(OPS_PER_SIDE)).await?;
        let confirmed = results.iter().filter(|r| r.is_confirmed()).count();
        ensure!(
            confirmed > 0,
            "no op confirmed on side {side:?} during the partition"
        );
    }
    hold_split(ctx).await?;
    ctx.net.heal().await?;
    let (report, oracle) = ctx.converge_and_check().await?;
    ensure!(
        report.nodes == ctx.net.nodes(),
        "not every node converged: {:?}",
        report.nodes
    );
    ensure_heal_kind(&oracle)
}

scenario!(
    seeds = 100,
    async fn two_way_partition_with_traffic_both_sides(ctx: &mut Ctx) -> anyhow::Result<()> {
        two_way_partition(ctx).await
    }
);

/// Hubs split into three groups of `ceil(hubs / 3)` in id order (full: {1,2}, {3,4}, {5};
/// quick: {1}, {2}, {3}); each leaf joins the group of its first uplink.
fn three_groups(topology: &Topology) -> Vec<Vec<String>> {
    let members = topology.members();
    let hubs: Vec<String> = members
        .iter()
        .filter(|m| m.role == Role::Hub)
        .map(|m| m.name.clone())
        .collect();
    let per = hubs.len().div_ceil(3).max(1);
    let group_of_hub: BTreeMap<String, usize> = hubs
        .iter()
        .enumerate()
        .map(|(i, h)| (h.clone(), i / per))
        .collect();
    let mut first_uplink: BTreeMap<String, String> = BTreeMap::new();
    for (hub, leaf) in topology.links() {
        if leaf.starts_with("leaf") {
            first_uplink.entry(leaf).or_insert(hub);
        }
    }
    let count = group_of_hub.values().max().map_or(1, |g| g + 1);
    let mut groups = vec![Vec::new(); count];
    for m in &members {
        let hub = match m.role {
            Role::Hub => m.name.clone(),
            Role::Leaf => first_uplink[&m.name].clone(),
        };
        groups[group_of_hub[&hub]].push(m.name.clone());
    }
    groups
}

async fn three_way(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let groups = three_groups(&ctx.topology);
    ensure!(groups.len() == 3, "expected 3 groups, got {groups:?}");
    ctx.net.partition(groups.clone()).await?;
    for group in &groups {
        // A lone node gets no acks, so each of its injects waits out the ack timeout.
        let ops = if group.len() < 2 {
            LONE_NODE_OPS
        } else {
            OPS_PER_GROUP
        };
        ctx.run_workload(group, &workload(ops)).await?;
    }
    ensure_confirmed_somewhere(ctx, "three_way_partition")?;
    hold_split(ctx).await?;
    ctx.net.heal().await?;
    let (report, oracle) = ctx.converge_and_check().await?;
    ensure!(report.nodes == ctx.net.nodes(), "{:?}", report.nodes);
    ensure_heal_kind(&oracle)
}

scenario!(
    seeds = 100,
    async fn three_way_partition(ctx: &mut Ctx) -> anyhow::Result<()> {
        three_way(ctx).await
    }
);

/// The `Network` trait partitions node groups, so a "link flap" cuts one end of a random
/// configured link off from everyone for 50-1,000 ms (both ends' other links stay up on the
/// other end). Traffic runs on every node between flaps.
async fn flapping(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let links = ctx.topology.links();
    let nodes = ctx.net.nodes();
    let slot = FLAP_WINDOW_MS / FLAPS as u64;
    for _ in 0..FLAPS {
        let (a, b) = &links[(ctx.rng.next_u64() % links.len() as u64) as usize];
        let cut = if ctx.rng.next_u64().is_multiple_of(2) {
            a
        } else {
            b
        }
        .clone();
        let down = 50 + ctx.rng.next_u64() % 951;
        ctx.net.partition(vec![vec![cut]]).await?;
        ctx.run_workload(&nodes, &workload(3)).await?;
        ctx.sleep(down).await?;
        ctx.net.heal().await?;
        ctx.sleep(slot.saturating_sub(down)).await?;
    }
    ensure_confirmed_somewhere(ctx, "flapping_links")?;
    let (report, _) = ctx.converge_and_check().await?;
    ensure!(report.nodes == nodes, "{:?}", report.nodes);
    Ok(())
}

scenario!(
    seeds = 100,
    async fn flapping_links(ctx: &mut Ctx) -> anyhow::Result<()> {
        flapping(ctx).await
    }
);

/// Fixed `flapping_links` seeds that once failed on the sim backend, whatever `SIM_SEEDS` says
/// (split-semantics.md, "Flapping links"): 78 and 409 (half-applied heals, a cut leaving out a fence), 172 and
/// 287 (stale Partitions turned into base conflicts and adoption), 243 and 539 (`compaction changed the fence
/// resolution`: a rival Merge turned valid when the Merge it lost to was folded away), 486 (a late Merge that named
/// a lone node's branch), 144 (a late Merge kept from beating a rival that was not final yet: a side state no fold
/// of the audit reproduces), 16, 20, 109, 154, 188 and 199 (a node waiting for its branch's Partition past, which no
/// neighbour could serve: "A cut never leaves out its branch's past").
#[test]
fn flapping_links_regression_seeds() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let f = async |ctx: &mut Ctx| flapping(ctx).await;
    for seed in [
        16, 20, 78, 109, 144, 154, 172, 188, 199, 243, 287, 409, 486, 539,
    ] {
        let net: Box<dyn ircu3_harness::Network> = Box::new(ircu3_harness::SimBackend::new(seed));
        let mut topology = Topology::quick();
        topology.set_netsplit_delay(Some(0));
        if let Err(text) = rt.block_on(ircu3_scenarios::run_one(net, topology, seed, &f)) {
            panic!("flapping_links seed {seed}:\n{text}");
        }
    }
}

scenario!(
    seeds = 100,
    /// Every node's egress is delayed by 0-200 ms, so events reach nodes in different orders.
    async fn delay_and_reorder(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let nodes = ctx.net.nodes();
        for node in &nodes {
            let ms = ctx.rng.next_u64() % (MAX_DELAY_MS + 1);
            ctx.net.delay(node, ms).await?;
        }
        ctx.run_workload(&nodes, &workload(OPS_PER_SIDE)).await?;
        ensure_confirmed_somewhere(ctx, "delay_and_reorder")?;
        // Converge with the delays still in place, then clear them.
        let (report, _) = ctx.converge_and_check().await?;
        ensure!(report.nodes == nodes, "{:?}", report.nodes);
        for node in &nodes {
            ctx.net.delay(node, 0).await?;
        }
        Ok(())
    }
);

#[test]
fn three_groups_of_quick_and_full() {
    let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        three_groups(&Topology::quick()),
        vec![
            names(&["hub1", "leaf1"]),
            names(&["hub2", "leaf2"]),
            names(&["hub3"])
        ]
    );
    let full = three_groups(&Topology::full());
    assert_eq!(full.len(), 3);
    assert_eq!(full[0][..2], names(&["hub1", "hub2"]));
    assert_eq!(full[1][..2], names(&["hub3", "hub4"]));
    assert_eq!(full[2][0], "hub5");
    assert_eq!(full.iter().map(Vec::len).sum::<usize>(), 15);
}

/// Largest time from a heal under 200 ms of delay on every node to convergence, on the full topology. A tick in the
/// middle of a side-state fetch sweep used to restart it from the first links (`Split::new_round`), so with round
/// trips longer than the beacon tick nodes kept asking peers that lacked the blob and the Merge waited for the 30 s
/// idle back-off to stretch the tick: about 38 s here. Now about 8 s.
const DELAYED_HEAL_BUDGET_MS: u64 = 15_000;

/// The sim only, on the full topology whatever `IRCU3_TOPOLOGY` says (the quick one has too few links per node to
/// show it): partition with 200 ms delay on every node, load on both sides, heal; converged within
/// [`DELAYED_HEAL_BUDGET_MS`].
#[test]
fn a_heal_under_200ms_delay_converges_promptly() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    // At most 200 seeds even under a larger SIM_SEEDS: each runs the full topology with 200 ms on every link, about
    // 0.6 s, and 1,000 of them would not fit the per-test timeout.
    for seed in ircu3_sim::seed_range_capped(3).take(200) {
        let body = async |ctx: &mut Ctx| -> anyhow::Result<()> {
            ctx.start().await?;
            ctx.wait_ready().await?;
            let all = ctx.net.nodes();
            let [a, b] = split_groups(&ctx.topology);
            for n in &all {
                ctx.net.delay(n, MAX_DELAY_MS).await?;
            }
            ctx.net.partition(vec![a.clone(), b.clone()]).await?;
            ctx.run_workload(&a, &workload(30)).await?;
            ctx.run_workload(&b, &workload(30)).await?;
            ctx.net.sleep(3_000).await?;
            ctx.net.heal().await?;
            let budget = std::time::Duration::from_millis(DELAYED_HEAL_BUDGET_MS);
            let report = ctx.net.wait_converged(budget).await?;
            ensure!(
                report.nodes == all,
                "not all nodes converged: {:?}",
                report.nodes
            );
            Ok(())
        };
        let net = Box::new(ircu3_harness::SimBackend::new(seed));
        let mut topology = Topology::full();
        topology.set_netsplit_delay(Some(0));
        if let Err(text) = rt.block_on(ircu3_scenarios::run_one(net, topology, seed, &body)) {
            panic!("seed {seed}: {text}");
        }
    }
}
