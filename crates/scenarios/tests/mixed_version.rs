//! The mixed-version scenario, on the simulator and Docker.
//!
//! - `rules_activate_after_upgrade`: every member may run the build's highest rules version but hubs 1-2 and the
//!   first half of the leaves are held at rules 1 (`max_rules_version = 1`), which blocks activation. After those
//!   nodes restart with the topology's maximum the network activates it within 10 s.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Context as _;
use anyhow::ensure;
use ircu3_harness::topology::Role;
use ircu3_harness::{ConvergedReport, NodeOverrides};
use ircu3_scenarios::{Ctx, scenario};
use ircu3_sim::workload::WorkloadConfig;

/// The rules version the held-back nodes advertise.
const RELEASED: u16 = ircu3_core::rules::INITIAL_RULES;
/// The next rules version, which every member of the topology may run.
const NEXT: u16 = ircu3_core::rules::SUPPORTED_MAX_RULES;

/// Activation budget after the last upgraded node is ready (spec: 10 s).
const ACTIVATION_TIMEOUT: Duration = Duration::from_secs(10);
/// Budget for a restarted node to finish joining.
const READY_TIMEOUT: Duration = Duration::from_secs(30);
/// Time the network runs before asserting it did not activate (the activation settle window
/// is `reachability_timeout_ms`, 2 s).
const NO_ACTIVATION_WAIT_MS: u64 = 5_000;

/// Hubs 1-2 and the first half of the leaves (full: leaves 1-5; quick: leaf1).
fn old_nodes(ctx: &Ctx) -> Vec<String> {
    let members = ctx.topology.members();
    let leaves = members.iter().filter(|m| m.role == Role::Leaf).count();
    members
        .into_iter()
        .filter(|m| match m.role {
            Role::Hub => m.id <= 2,
            Role::Leaf => (m.id as usize) <= leaves / 2 || leaves == 1,
        })
        .map(|m| m.name)
        .collect()
}

fn ensure_rules(report: &ConvergedReport, version: u16) -> anyhow::Result<()> {
    for (name, s) in &report.states {
        ensure!(
            s.rules_version == version && s.state.rules_version == version,
            "{name} runs rules v{} (state v{}), expected v{version}",
            s.rules_version,
            s.state.rules_version
        );
    }
    Ok(())
}

scenario!(
    seeds = 100,
    async fn rules_activate_after_upgrade(ctx: &mut Ctx) -> anyhow::Result<()> {
        ctx.topology.set_unreleased_rules(Some(NEXT));
        let old = old_nodes(ctx);
        let overrides: BTreeMap<String, NodeOverrides> = old
            .iter()
            .map(|n| {
                (
                    n.clone(),
                    NodeOverrides {
                        max_rules_version: Some(RELEASED),
                        ..NodeOverrides::default()
                    },
                )
            })
            .collect();
        ctx.start_with(overrides).await?;
        ctx.sim_noise().await?;
        let all = ctx.net.nodes();

        ctx.run_workload(
            &all,
            &WorkloadConfig {
                ops: 60,
                ..WorkloadConfig::default()
            },
        )
        .await?;
        ctx.sleep(NO_ACTIVATION_WAIT_MS).await?;
        let (report, _) = ctx.converge_and_check().await?;
        ensure_rules(&report, RELEASED)?;

        for node in &old {
            ctx.net.restart(node, NodeOverrides::default()).await?;
        }
        for node in &old {
            ctx.net.wait_ready(node, READY_TIMEOUT).await?;
        }
        ctx.wait_rules_within(NEXT, ACTIVATION_TIMEOUT)
            .await
            .context("activation after the upgrade")?;

        ctx.run_workload(
            &all,
            &WorkloadConfig {
                ops: 60,
                ..WorkloadConfig::default()
            },
        )
        .await?;
        let (report, _) = ctx.converge_and_check().await?;
        ensure!(report.nodes == all, "{:?}", report.nodes);
        ensure_rules(&report, NEXT)
    }
);
