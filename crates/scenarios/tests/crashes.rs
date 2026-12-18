//! Crash scenarios, on the simulator and Docker: nodes are killed in the middle of
//! a workload and restarted (a restarted node joins, `Joining` -> `Ready`, before it accepts
//! injections). Every scenario ends with `converge_and_check`, which asserts that no confirmed
//! event is lost (held and not cut off by an exclusion) and that all live nodes agree.
//!
//! Sim runs add random clock faults per seed (`Ctx::sim_noise`); Docker runs use the scripted
//! faults only.

use std::time::Duration;

use anyhow::{Context, ensure};
use ircu3_core::ids::Incarnation;
use ircu3_harness::NodeOverrides;
use ircu3_harness::topology::Role;
use ircu3_scenarios::{Ctx, scenario, split_groups};
use ircu3_sim::workload::WorkloadConfig;

/// Ops before a kill, while a node is down, and after its restart.
const OPS_BEFORE: usize = 100;
const OPS_DOWN: usize = 100;
const OPS_AFTER: usize = 50;
/// Ops for a side reduced to one node (quick's hub3), whose injects all time out unconfirmed.
const LONE_NODE_OPS: usize = 10;
/// Budget for a restarted node to finish joining.
const READY_TIMEOUT: Duration = Duration::from_secs(30);

fn workload(ops: usize) -> WorkloadConfig {
    WorkloadConfig {
        ops,
        ..WorkloadConfig::default()
    }
}

async fn start(ctx: &mut Ctx) -> anyhow::Result<()> {
    ctx.start().await?;
    ctx.sim_noise().await?;
    ctx.wait_ready().await
}

fn names(ctx: &Ctx, role: Role) -> Vec<String> {
    ctx.topology
        .members()
        .into_iter()
        .filter(|m| m.role == role)
        .map(|m| m.name)
        .collect()
}

fn last(v: &[String]) -> anyhow::Result<String> {
    v.last().cloned().context("topology has no such member")
}

async fn incarnation(ctx: &mut Ctx, node: &str) -> anyhow::Result<Incarnation> {
    Ok(ctx.net.state(node).await?.incarnation)
}

fn without(all: &[String], gone: &[String]) -> Vec<String> {
    all.iter().filter(|n| !gone.contains(n)).cloned().collect()
}

/// Workload on all nodes, kill `victims` mid-load, workload on the rest, restart the victims
/// (each must join with a new incarnation), workload on all nodes, then converge and check.
async fn kill_under_load_then_restart(ctx: &mut Ctx, victims: &[String]) -> anyhow::Result<()> {
    start(ctx).await?;
    let all = ctx.net.nodes();
    let mut before = Vec::new();
    for v in victims {
        before.push(incarnation(ctx, v).await?);
    }
    ctx.run_workload(&all, &workload(OPS_BEFORE)).await?;
    for v in victims {
        ctx.net.kill(v).await?;
    }
    let survivors = without(&all, victims);
    ctx.run_workload(&survivors, &workload(OPS_DOWN)).await?;
    for v in victims {
        ctx.net.restart(v, NodeOverrides::default()).await?;
    }
    for (v, old) in victims.iter().zip(before) {
        ctx.net.wait_ready(v, READY_TIMEOUT).await?;
        let new = incarnation(ctx, v).await?;
        ensure!(new > old, "{v}: incarnation {new:?} not above {old:?}");
    }
    ctx.run_workload(&all, &workload(OPS_AFTER)).await?;
    ensure!(
        !ctx.history.confirmed().is_empty(),
        "no injection was confirmed"
    );
    let (report, _) = ctx.converge_and_check().await?;
    ensure!(
        report.nodes == all,
        "not every node converged: {:?}",
        report.nodes
    );
    Ok(())
}

scenario!(
    seeds = 200,
    async fn kill_leaf_under_load_then_restart(ctx: &mut Ctx) -> anyhow::Result<()> {
        let leaf = last(&names(ctx, Role::Leaf))?;
        kill_under_load_then_restart(ctx, &[leaf]).await
    }
);

scenario!(
    seeds = 200,
    async fn kill_hub_under_load_then_restart(ctx: &mut Ctx) -> anyhow::Result<()> {
        // hub2: every leaf keeps another uplink (quick: leaf1 via hub1, leaf2 via hub3).
        let hub = names(ctx, Role::Hub)
            .get(1)
            .cloned()
            .context("need two hubs")?;
        kill_under_load_then_restart(ctx, &[hub]).await
    }
);

scenario!(
    seeds = 200,
    async fn kill_two_nodes_simultaneously(ctx: &mut Ctx) -> anyhow::Result<()> {
        // hub1 and the last leaf, whose uplinks do not include hub1 only.
        let hub = names(ctx, Role::Hub)
            .first()
            .cloned()
            .context("need a hub")?;
        let leaf = last(&names(ctx, Role::Leaf))?;
        kill_under_load_then_restart(ctx, &[hub, leaf]).await
    }
);

scenario!(
    seeds = 100,
    /// A node of side B is killed and restarted while A and B are split: it joins from B's
    /// peers alone, then the heal merges everything.
    async fn restart_during_partition(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let all = ctx.net.nodes();
        let [a, b] = split_groups(&ctx.topology);
        let victim = last(&b)?;
        let old = incarnation(ctx, &victim).await?;
        ctx.net.partition(vec![a.clone(), b.clone()]).await?;
        ctx.run_workload(&a, &workload(OPS_BEFORE / 2)).await?;
        ctx.run_workload(&b, &workload(OPS_BEFORE / 2)).await?;
        ctx.net.kill(&victim).await?;
        let b_rest = without(&b, std::slice::from_ref(&victim));
        ctx.run_workload(&a, &workload(OPS_DOWN / 2)).await?;
        // A lone node gets no acks, so each of its injects waits out the ack timeout.
        let b_ops = if b_rest.len() < 2 {
            LONE_NODE_OPS
        } else {
            OPS_DOWN / 2
        };
        ctx.run_workload(&b_rest, &workload(b_ops)).await?;
        ctx.net.restart(&victim, NodeOverrides::default()).await?;
        ctx.net.wait_ready(&victim, READY_TIMEOUT).await?;
        let new = incarnation(ctx, &victim).await?;
        ensure!(new > old, "{victim}: incarnation {new:?} not above {old:?}");
        ctx.run_workload(&b, &workload(OPS_AFTER)).await?;
        ctx.run_workload(&a, &workload(OPS_AFTER)).await?;
        ctx.net.heal().await?;
        ensure!(
            !ctx.history.confirmed().is_empty(),
            "no injection was confirmed"
        );
        let (report, _) = ctx.converge_and_check().await?;
        ensure!(
            report.nodes == all,
            "not every node converged: {:?}",
            report.nodes
        );
        Ok(())
    }
);
